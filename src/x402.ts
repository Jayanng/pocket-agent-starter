import type { PaymentPolicy, PaymentRequirements } from "@x402/fetch";
import {
  HttpFetchError,
  HttpRedirectError,
  HttpTimeoutError,
  ResponseTooLargeError,
  boundedFetch,
  resolveHttpLimits,
  type FetchInput,
  type HttpLimits,
} from "./http.js";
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

/**
 * Total record check. Array.isArray throws on a revoked proxy, so
 * the check itself is guarded: a revoked proxy is simply not a
 * record, and every entry point then refuses it with its fixed
 * PaymentTermsError instead of leaking a raw TypeError.
 */
function isRecord(value: unknown): value is Record<string, unknown> {
  try {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  } catch {
    return false;
  }
}

/** Exact bounds enforced before regex, decoding, BigInt, or stringify work. */
export const MAX_PAYMENT_REQUIRED_HEADER_CHARS = 65_536;
export const MAX_PAYMENT_RESPONSE_HEADER_CHARS = 16_384;
export const MAX_PAYMENT_RESPONSE_DEPTH = 16;
export const MAX_PAYMENT_RESPONSE_NODES = 1_000;
export const MAX_PAYMENT_ACCEPTS = 32;
export const MAX_PAYMENT_AMOUNT_DIGITS = 78;
export const MAX_PAYMENT_SCHEME_CHARS = 32;
export const MAX_PAYMENT_NETWORK_CHARS = 64;
export const MAX_PAYMENT_RESOURCE_URL_CHARS = 2_048;
export const MAX_PAYMENT_RESOURCE_MIME_TYPE_CHARS = 128;
export const MAX_PAYMENT_RESOURCE_DESCRIPTION_CHARS = 1_024;
export const MAX_PAYMENT_RESOURCE_SERVICE_NAME_CHARS = 256;
export const MAX_PAYMENT_RESOURCE_ICON_URL_CHARS = 2_048;
export const MAX_PAYMENT_RESOURCE_TAGS = 32;
export const MAX_PAYMENT_RESOURCE_TAG_CHARS = 128;
export const MAX_CALLER_HEADERS = 100;
export const MAX_CALLER_HEADER_NAME_CHARS = 256;
export const MAX_CALLER_HEADER_VALUE_CHARS = 8_192;

/** Bounds on a payment term extra object, enforced while parsing. */
export const MAX_PAYMENT_EXTRA_DEPTH = 16;
export const MAX_PAYMENT_EXTRA_NODES = 1_000;
export const MAX_PAYMENT_EXTRA_SERIALIZED_CHARS = 16_384;

/**
 * Bounds on unknown fields in a 402 challenge, at the top level, in
 * the resource, and in each accept. The node, depth, and serialized
 * limits match the extra and payment-response bounds. One budget is
 * shared across a whole challenge decode or live challenge
 * validation, so unknown fields cannot grow without limit by being
 * split across levels or accepts. The legitimate Pocket challenge
 * extensions block sits far inside these limits.
 */
export const MAX_PAYMENT_UNKNOWN_FIELDS = 32;
export const MAX_PAYMENT_UNKNOWN_KEY_CHARS = 256;
export const MAX_PAYMENT_UNKNOWN_DEPTH = 16;
export const MAX_PAYMENT_UNKNOWN_NODES = 1_000;
export const MAX_PAYMENT_UNKNOWN_SERIALIZED_CHARS = 16_384;

class BoundedValueError extends Error {}

/**
 * Collect own enumerable string keys one at a time and stop as soon as
 * the caller budget is exceeded. This never builds an entries or
 * values array for a huge object, and it never accesses a value.
 */
function collectOwnEnumerableKeys(value: object, maxKeys: number): string[] {
  const keys: string[] = [];
  for (const key in value) {
    if (!Object.prototype.hasOwnProperty.call(value, key)) continue;
    if (keys.length >= maxKeys) throw new BoundedValueError("too many keys");
    keys.push(key);
  }
  return keys;
}

function requireString(
  record: Record<string, unknown>,
  field: string,
  label: string,
  maxChars: number,
): string {
  const value = record[field];
  if (typeof value !== "string" || value.length === 0 || value.length > maxChars) {
    throw new PaymentTermsError(`${label} field ${field} must be a non-empty bounded string`);
  }
  return value;
}

function optionalString(
  record: Record<string, unknown>,
  field: string,
  label: string,
  maxChars: number,
): string | undefined {
  const value = record[field];
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string" || value.length > maxChars) {
    throw new PaymentTermsError(`${label} field ${field} must be a bounded string`);
  }
  return value;
}

const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const PAYMENT_SCHEME = /^[A-Za-z0-9][A-Za-z0-9_-]*$/;
const CAIP2_NETWORK = /^[a-z0-9-]{3,8}:[-_A-Za-z0-9]{1,32}$/;
const MIME_TYPE =
  /^[A-Za-z0-9!#$&^_.+-]+\/[A-Za-z0-9!#$&^_.+-]+(?:\s*;\s*[A-Za-z0-9!#$&^_.+-]+=[A-Za-z0-9!#$&^_.+-]+)*$/;

type ExtraFrame =
  | {
      kind: "value";
      value: unknown;
      depth: number;
      assign: (value: unknown) => void;
    }
  | {
      kind: "child";
      parent: Record<string, unknown> | unknown[];
      key: string | number;
      depth: number;
      assign: (value: unknown) => void;
    }
  | { kind: "exit"; value: object };

/**
 * Snapshot a payment term extra object iteratively: plain JSON values
 * only, bounded depth, reserved node count, key and string lengths,
 * and serialized size. Child counts are checked against the remaining
 * node budget before any child frames are pushed, object keys are
 * iterated lazily with an early stop, and each child value is read
 * exactly once when its frame is processed. The returned clone is
 * detached from getters and proxies on the input, so later quote
 * matching cannot be changed by the object that supplied the extra.
 */
function snapshotPaymentExtra(
  extra: Record<string, unknown>,
  label: string,
): Record<string, unknown> {
  let result: Record<string, unknown> = {};
  let reservedNodes = 1;
  let estimatedChars = 0;
  const addEstimated = (chars: number): void => {
    estimatedChars += chars;
    if (estimatedChars > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
      throw new PaymentTermsError(
        `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
      );
    }
  };
  const path = new Set<object>();
  const stack: ExtraFrame[] = [
    {
      kind: "value",
      value: extra,
      depth: 0,
      assign: (value) => {
        result = value as Record<string, unknown>;
      },
    },
  ];
  try {
    while (stack.length > 0) {
      const frame = stack.pop() as ExtraFrame;
      if (frame.kind === "exit") {
        path.delete(frame.value);
        continue;
      }
      const value =
        frame.kind === "child"
          ? (frame.parent as Record<string | number, unknown>)[frame.key]
          : frame.value;
      if (frame.depth > MAX_PAYMENT_EXTRA_DEPTH) {
        throw new PaymentTermsError(
          `${label} extra exceeds the depth limit of ${MAX_PAYMENT_EXTRA_DEPTH}`,
        );
      }
      if (value === null || typeof value === "boolean") {
        addEstimated(value === false ? 5 : 4);
        frame.assign(value);
        continue;
      }
      if (typeof value === "string") {
        if (value.length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
          throw new PaymentTermsError(
            `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
          );
        }
        addEstimated(value.length + 2);
        frame.assign(value);
        continue;
      }
      if (typeof value === "number") {
        if (!Number.isFinite(value)) {
          throw new PaymentTermsError(`${label} extra contains a non-finite number`);
        }
        addEstimated(String(value).length);
        frame.assign(value);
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
        const remainingNodes = MAX_PAYMENT_EXTRA_NODES - reservedNodes;
        let keys: string[] | undefined;
        let childCount: number;
        if (Array.isArray(value)) {
          childCount = value.length;
          if (childCount > remainingNodes) {
            throw new PaymentTermsError(
              `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_NODES} node limit`,
            );
          }
          try {
            keys = collectOwnEnumerableKeys(value, childCount);
          } catch (error) {
            if (error instanceof BoundedValueError) {
              throw new PaymentTermsError(
                `${label} extra contains array properties JSON cannot carry`,
              );
            }
            throw error;
          }
          if (
            keys.length !== childCount ||
            keys.some(
              (key) =>
                key.length > 10 ||
                !/^(0|[1-9]\d*)$/.test(key) ||
                Number(key) >= childCount,
            )
          ) {
            throw new PaymentTermsError(
              `${label} extra contains array properties JSON cannot carry`,
            );
          }
          addEstimated(2 + Math.max(0, childCount - 1));
        } else {
          try {
            keys = collectOwnEnumerableKeys(value, remainingNodes);
          } catch (error) {
            if (error instanceof BoundedValueError) {
              throw new PaymentTermsError(
                `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_NODES} node limit`,
              );
            }
            throw error;
          }
          childCount = keys.length;
          addEstimated(2 + Math.max(0, childCount - 1));
          for (const key of keys) {
            if (key.length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
              throw new PaymentTermsError(
                `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
              );
            }
            addEstimated(key.length + 3);
          }
        }
        if (childCount > 0 && frame.depth >= MAX_PAYMENT_EXTRA_DEPTH) {
          throw new PaymentTermsError(
            `${label} extra exceeds the depth limit of ${MAX_PAYMENT_EXTRA_DEPTH}`,
          );
        }
        reservedNodes += childCount;
        const clone: Record<string, unknown> | unknown[] = Array.isArray(value)
          ? new Array<unknown>(childCount)
          : {};
        frame.assign(clone);
        path.add(value);
        stack.push({ kind: "exit", value });
        for (let index = childCount - 1; index >= 0; index -= 1) {
          if (Array.isArray(value)) {
            const childIndex = index;
            stack.push({
              kind: "child",
              parent: value,
              key: childIndex,
              depth: frame.depth + 1,
              assign: (child) => {
                (clone as unknown[])[childIndex] = child;
              },
            });
          } else {
            const key = (keys as string[])[index] as string;
            stack.push({
              kind: "child",
              parent: value,
              key,
              depth: frame.depth + 1,
              assign: (child) => {
                Object.defineProperty(clone, key, {
                  value: child,
                  enumerable: true,
                  writable: true,
                  configurable: true,
                });
              },
            });
          }
        }
        continue;
      }
      throw new PaymentTermsError(`${label} extra contains a value JSON cannot carry`);
    }
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError(`${label} extra is malformed`);
  }
  let serialized: string | undefined;
  try {
    serialized = JSON.stringify(result) as string | undefined;
  } catch {
    throw new PaymentTermsError(`${label} extra cannot be serialized`);
  }
  if (serialized === undefined || serialized.length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
    throw new PaymentTermsError(
      `${label} extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
    );
  }
  return result;
}

interface UnknownFieldBudget {
  nodes: number;
  chars: number;
}

function newUnknownFieldBudget(): UnknownFieldBudget {
  return { nodes: 0, chars: 0 };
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

type UnknownFrame =
  | { kind: "value"; value: unknown; depth: number }
  | {
      kind: "child";
      parent: Record<string, unknown> | unknown[];
      key: string | number;
      depth: number;
    }
  | { kind: "exit"; value: object };

/**
 * Bound-validate one unknown field value iteratively: plain JSON
 * values only, bounded depth, reserved node count, key lengths,
 * and serialized size charged against the shared challenge budget.
 * Child counts are checked against the remaining node budget
 * before child frames are pushed, object keys are iterated lazily
 * with an early stop, and each child value is read exactly once.
 * The value itself is never retained or returned.
 */
function validateUnknownValue(
  value: unknown,
  label: string,
  budget: UnknownFieldBudget,
): void {
  const boundsError = () =>
    new PaymentTermsError(`${label} unknown fields exceed the documented bounds`);
  const malformedError = () =>
    new PaymentTermsError(`${label} unknown fields are malformed`);
  const chargeNodes = (count: number): void => {
    budget.nodes += count;
    if (budget.nodes > MAX_PAYMENT_UNKNOWN_NODES) throw boundsError();
  };
  const chargeChars = (count: number): void => {
    budget.chars += count;
    if (budget.chars > MAX_PAYMENT_UNKNOWN_SERIALIZED_CHARS) throw boundsError();
  };
  const chargeString = (text: string, extra: number): void => {
    const remaining = MAX_PAYMENT_UNKNOWN_SERIALIZED_CHARS - budget.chars - extra;
    if (remaining < 0) throw boundsError();
    chargeChars(jsonEscapedLength(text, remaining) + extra);
  };
  chargeNodes(1);
  const path = new Set<object>();
  const stack: UnknownFrame[] = [{ kind: "value", value, depth: 0 }];
  try {
    while (stack.length > 0) {
      const frame = stack.pop() as UnknownFrame;
      if (frame.kind === "exit") {
        path.delete(frame.value);
        continue;
      }
      const item =
        frame.kind === "child"
          ? (frame.parent as Record<string | number, unknown>)[frame.key]
          : frame.value;
      if (frame.depth > MAX_PAYMENT_UNKNOWN_DEPTH) throw boundsError();
      if (item === null || typeof item === "boolean") {
        chargeChars(item === false ? 5 : 4);
        continue;
      }
      if (typeof item === "string") {
        chargeString(item, 2);
        continue;
      }
      if (typeof item === "number") {
        if (!Number.isFinite(item)) throw malformedError();
        chargeChars(String(item).length);
        continue;
      }
      if (!Array.isArray(item) && !isRecord(item)) throw malformedError();
      if (path.has(item)) throw malformedError();
      let keys: string[];
      let childCount: number;
      if (Array.isArray(item)) {
        childCount = item.length;
        const names = Object.getOwnPropertyNames(item);
        const symbols = Object.getOwnPropertySymbols(item);
        if (symbols.length > 0 || names.length !== childCount + 1) {
          throw malformedError();
        }
        try {
          keys = collectOwnEnumerableKeys(item, childCount);
        } catch (error) {
          if (error instanceof BoundedValueError) throw malformedError();
          throw error;
        }
        if (
          keys.length !== childCount ||
          keys.some(
            (key) =>
              key.length > 10 || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= childCount,
          )
        ) {
          throw malformedError();
        }
      } else {
        const prototype = Object.getPrototypeOf(item) as unknown;
        if (prototype !== Object.prototype && prototype !== null) {
          throw malformedError();
        }
        const remainingNodes = MAX_PAYMENT_UNKNOWN_NODES - budget.nodes;
        try {
          keys = collectOwnEnumerableKeys(item, remainingNodes);
        } catch (error) {
          if (error instanceof BoundedValueError) throw boundsError();
          throw error;
        }
        const names = Object.getOwnPropertyNames(item);
        const symbols = Object.getOwnPropertySymbols(item);
        if (symbols.length > 0 || names.length !== keys.length) {
          throw malformedError();
        }
        childCount = keys.length;
        for (const key of keys) {
          if (key.length > MAX_PAYMENT_UNKNOWN_KEY_CHARS) throw boundsError();
          chargeString(key, 3);
        }
      }
      if (childCount > 0 && frame.depth >= MAX_PAYMENT_UNKNOWN_DEPTH) {
        throw boundsError();
      }
      chargeNodes(childCount);
      chargeChars(2 + Math.max(0, childCount - 1));
      path.add(item);
      stack.push({ kind: "exit", value: item });
      for (let index = childCount - 1; index >= 0; index -= 1) {
        if (Array.isArray(item)) {
          stack.push({ kind: "child", parent: item, key: index, depth: frame.depth + 1 });
        } else {
          stack.push({
            kind: "child",
            parent: item,
            key: keys[index] as string,
            depth: frame.depth + 1,
          });
        }
      }
    }
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw malformedError();
  }
}

/**
 * Bound-validate every field of a challenge record that is not a
 * known field, charging the shared challenge budget. Unknown field
 * names are never interpolated into error messages.
 */
function validateUnknownFields(
  record: Record<string, unknown>,
  knownFields: ReadonlySet<string>,
  label: string,
  budget: UnknownFieldBudget,
): void {
  try {
    let keys: string[];
    try {
      keys = collectOwnEnumerableKeys(
        record,
        knownFields.size + MAX_PAYMENT_UNKNOWN_FIELDS,
      );
    } catch (error) {
      if (error instanceof BoundedValueError) {
        throw new PaymentTermsError(
          `${label} unknown fields exceed the documented bounds`,
        );
      }
      throw error;
    }
    const unknownKeys = keys.filter((key) => !knownFields.has(key));
    if (unknownKeys.length > MAX_PAYMENT_UNKNOWN_FIELDS) {
      throw new PaymentTermsError(
        `${label} unknown fields exceed the documented bounds`,
      );
    }
    for (const key of unknownKeys) {
      if (key.length > MAX_PAYMENT_UNKNOWN_KEY_CHARS) {
        throw new PaymentTermsError(
          `${label} unknown fields exceed the documented bounds`,
        );
      }
      budget.nodes += 1;
      if (budget.nodes > MAX_PAYMENT_UNKNOWN_NODES) {
        throw new PaymentTermsError(
          `${label} unknown fields exceed the documented bounds`,
        );
      }
      const remaining =
        MAX_PAYMENT_UNKNOWN_SERIALIZED_CHARS - budget.chars - 3;
      if (remaining < 0) {
        throw new PaymentTermsError(
          `${label} unknown fields exceed the documented bounds`,
        );
      }
      budget.chars += jsonEscapedLength(key, remaining) + 3;
      if (budget.chars > MAX_PAYMENT_UNKNOWN_SERIALIZED_CHARS) {
        throw new PaymentTermsError(
          `${label} unknown fields exceed the documented bounds`,
        );
      }
      const fieldValue: unknown = record[key];
      validateUnknownValue(fieldValue, label, budget);
    }
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError(`${label} unknown fields are malformed`);
  }
}

const PAYMENT_TERM_FIELDS = new Set([
  "scheme",
  "network",
  "amount",
  "asset",
  "payTo",
  "maxTimeoutSeconds",
  "extra",
]);
const PAYMENT_RESOURCE_FIELDS = new Set([
  "url",
  "mimeType",
  "description",
  "serviceName",
  "iconUrl",
  "tags",
]);
const PAYMENT_CHALLENGE_FIELDS = new Set(["x402Version", "resource", "accepts"]);

function parsePaymentTermInternal(
  value: unknown,
  index: number,
  budget: UnknownFieldBudget,
): PaymentTerm {
  const safeIndex =
    Number.isSafeInteger(index) && index >= 0 && index <= 10_000 ? index : 0;
  const label = `402 accepts[${safeIndex}]`;
  try {
    if (!isRecord(value)) throw new PaymentTermsError(`${label} is not an object`);
    validateUnknownFields(value, PAYMENT_TERM_FIELDS, label, budget);
    const scheme = requireString(value, "scheme", label, MAX_PAYMENT_SCHEME_CHARS);
    const network = requireString(value, "network", label, MAX_PAYMENT_NETWORK_CHARS);
    const amount = requireString(value, "amount", label, MAX_PAYMENT_AMOUNT_DIGITS);
    const asset = requireString(value, "asset", label, 42);
    const payTo = requireString(value, "payTo", label, 42);
    if (!PAYMENT_SCHEME.test(scheme)) {
      throw new PaymentTermsError(`${label} scheme is malformed`);
    }
    if (!CAIP2_NETWORK.test(network)) {
      throw new PaymentTermsError(`${label} network is not a CAIP-2 identifier`);
    }
    if (!/^\d+$/.test(amount) || !/[1-9]/.test(amount)) {
      throw new PaymentTermsError(`${label} amount is not a positive atomic amount`);
    }
    if (!EVM_ADDRESS.test(asset)) {
      throw new PaymentTermsError(`${label} asset is not an EVM address`);
    }
    if (!EVM_ADDRESS.test(payTo)) {
      throw new PaymentTermsError(`${label} payTo is not an EVM address`);
    }
    const maxTimeoutSeconds = value.maxTimeoutSeconds;
    if (
      typeof maxTimeoutSeconds !== "number" ||
      !Number.isSafeInteger(maxTimeoutSeconds) ||
      maxTimeoutSeconds <= 0 ||
      maxTimeoutSeconds > 3600
    ) {
      throw new PaymentTermsError(
        `${label} maxTimeoutSeconds must be an integer from 1 to 3600`,
      );
    }
    const rawExtra = value.extra;
    let extra: Record<string, unknown> = {};
    if (rawExtra !== undefined && rawExtra !== null) {
      if (!isRecord(rawExtra)) throw new PaymentTermsError(`${label} extra is not an object`);
      extra = snapshotPaymentExtra(rawExtra, label);
    }
    return { scheme, network, amount, asset, payTo, maxTimeoutSeconds, extra };
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError(`${label} is malformed`);
  }
}

export function parsePaymentTerm(value: unknown, index = 0): PaymentTerm {
  return parsePaymentTermInternal(value, index, newUnknownFieldBudget());
}

function parseResource(
  value: unknown,
  budget: UnknownFieldBudget = newUnknownFieldBudget(),
): PaymentResource {
  try {
    if (!isRecord(value)) throw new PaymentTermsError("402 resource is not an object");
    validateUnknownFields(value, PAYMENT_RESOURCE_FIELDS, "402 resource", budget);
    const url = requireString(
      value,
      "url",
      "402 resource",
      MAX_PAYMENT_RESOURCE_URL_CHARS,
    );
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      throw new PaymentTermsError("402 resource url is not a valid URL");
    }
    if (parsed.protocol !== "https:") {
      throw new PaymentTermsError("402 resource url must use https");
    }
    const mimeType = optionalString(
      value,
      "mimeType",
      "402 resource",
      MAX_PAYMENT_RESOURCE_MIME_TYPE_CHARS,
    );
    if (mimeType !== undefined && !MIME_TYPE.test(mimeType)) {
      throw new PaymentTermsError("402 resource mimeType is malformed");
    }
    // Server-supplied resource metadata is validated against fixed
    // bounds and then omitted. Description, service name, tags, and
    // icon URL are untrusted instruction-bearing text and are never
    // returned in payment terms. Only the bound URL and a strictly
    // shaped mime type are kept.
    optionalString(
      value,
      "description",
      "402 resource",
      MAX_PAYMENT_RESOURCE_DESCRIPTION_CHARS,
    );
    optionalString(
      value,
      "serviceName",
      "402 resource",
      MAX_PAYMENT_RESOURCE_SERVICE_NAME_CHARS,
    );
    optionalString(
      value,
      "iconUrl",
      "402 resource",
      MAX_PAYMENT_RESOURCE_ICON_URL_CHARS,
    );
    const rawTags = value.tags;
    if (rawTags !== undefined && rawTags !== null) {
      if (!Array.isArray(rawTags) || rawTags.length > MAX_PAYMENT_RESOURCE_TAGS) {
        throw new PaymentTermsError("402 resource tags must be a bounded array of strings");
      }
      for (let index = 0; index < rawTags.length; index += 1) {
        const tag: unknown = rawTags[index];
        if (typeof tag !== "string" || tag.length > MAX_PAYMENT_RESOURCE_TAG_CHARS) {
          throw new PaymentTermsError(
            "402 resource tags must be a bounded array of strings",
          );
        }
      }
    }
    const resource: PaymentResource = { url };
    if (mimeType !== undefined) resource.mimeType = mimeType;
    return resource;
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("402 resource is malformed");
  }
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
 * before authorization. Error messages are fixed text: server and
 * caller values are never interpolated into them.
 */
export function assertResourceBinding(
  resourceUrl: string,
  expected: ExpectedPaymentBinding,
): void {
  let endpointValue: unknown;
  let serviceIdValue: unknown;
  try {
    if (!isRecord(expected)) {
      throw new PaymentTermsError("Expected payment binding is malformed");
    }
    endpointValue = expected.endpoint;
    serviceIdValue = expected.serviceId;
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("Expected payment binding is malformed");
  }
  if (endpointValue === undefined && serviceIdValue === undefined) return;
  if (
    typeof resourceUrl !== "string" ||
    resourceUrl.length === 0 ||
    resourceUrl.length > MAX_PAYMENT_RESOURCE_URL_CHARS
  ) {
    throw new PaymentTermsError("402 resource url is not a valid bounded URL");
  }
  if (
    endpointValue !== undefined &&
    (typeof endpointValue !== "string" ||
      endpointValue.length === 0 ||
      endpointValue.length > MAX_PAYMENT_RESOURCE_URL_CHARS)
  ) {
    throw new PaymentTermsError("Requested endpoint is not a valid bounded URL");
  }
  if (
    serviceIdValue !== undefined &&
    (typeof serviceIdValue !== "string" ||
      serviceIdValue.length === 0 ||
      serviceIdValue.length > 256 ||
      /\s/.test(serviceIdValue))
  ) {
    throw new PaymentTermsError("Requested service id is malformed");
  }
  const endpointText = endpointValue as string | undefined;
  const serviceId = serviceIdValue as string | undefined;
  let resource: URL;
  try {
    resource = new URL(resourceUrl);
  } catch {
    throw new PaymentTermsError("402 resource url is not a valid URL");
  }
  if (resource.protocol !== "https:") {
    throw new PaymentTermsError("402 resource url must use https");
  }
  if (endpointText) {
    let endpoint: URL;
    try {
      endpoint = new URL(endpointText);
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
        "402 resource is not bound to the requested endpoint",
      );
    }
    if (serviceId && !pathSegments(endpoint).includes(serviceId)) {
      throw new PaymentTermsError(
        "Requested endpoint does not contain the requested service id",
      );
    }
  }
  if (serviceId && !pathSegments(resource).includes(serviceId)) {
    throw new PaymentTermsError(
      "402 resource does not contain the requested service id",
    );
  }
}

export function selectBaseUsdcTerm(accepts: PaymentTerm[]): PaymentTerm {
  let acceptsLength: number;
  try {
    if (!Array.isArray(accepts)) {
      throw new PaymentTermsError("402 accepts is not an array");
    }
    acceptsLength = accepts.length;
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("402 accepts is malformed");
  }
  if (acceptsLength > MAX_PAYMENT_ACCEPTS) {
    throw new PaymentTermsError(
      `402 terms contain more than ${MAX_PAYMENT_ACCEPTS} payment options`,
    );
  }
  const parsed: PaymentTerm[] = [];
  for (let index = 0; index < acceptsLength; index += 1) {
    let term: unknown;
    try {
      term = accepts[index];
    } catch {
      throw new PaymentTermsError("402 accepts is malformed");
    }
    parsed.push(parsePaymentTerm(term, index));
  }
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

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function decodePaymentRequired(
  headerValue: string,
  expected: ExpectedPaymentBinding = {},
): PaymentTerms {
  if (typeof headerValue !== "string") {
    throw new PaymentTermsError("402 payment-required header is empty");
  }
  if (headerValue.length > MAX_PAYMENT_REQUIRED_HEADER_CHARS) {
    throw new PaymentTermsError(
      `402 payment-required header exceeds the ${MAX_PAYMENT_REQUIRED_HEADER_CHARS} character limit`,
    );
  }
  const compact = headerValue.trim();
  if (compact.length === 0) {
    throw new PaymentTermsError("402 payment-required header is empty");
  }
  if (!BASE64.test(compact)) {
    throw new PaymentTermsError("402 payment-required header is not valid base64");
  }
  let parsed: unknown;
  try {
    const decoded = Buffer.from(compact, "base64").toString("utf8");
    parsed = JSON.parse(decoded) as unknown;
  } catch {
    throw new PaymentTermsError("402 payment-required header does not contain JSON");
  }
  if (!isRecord(parsed)) throw new PaymentTermsError("402 terms are not a JSON object");
  const version: unknown = parsed.x402Version;
  const rawResource: unknown = parsed.resource;
  const rawAccepts: unknown = parsed.accepts;
  if (version !== 2) {
    throw new PaymentTermsError(
      "Unsupported x402 version; this starter requires version 2",
    );
  }
  const unknownBudget = newUnknownFieldBudget();
  validateUnknownFields(parsed, PAYMENT_CHALLENGE_FIELDS, "402 terms", unknownBudget);
  const resource = parseResource(rawResource, unknownBudget);
  assertResourceBinding(resource.url, expected);
  if (!Array.isArray(rawAccepts) || rawAccepts.length === 0) {
    throw new PaymentTermsError("402 terms contain no payment options");
  }
  if (rawAccepts.length > MAX_PAYMENT_ACCEPTS) {
    throw new PaymentTermsError(
      `402 terms contain more than ${MAX_PAYMENT_ACCEPTS} payment options`,
    );
  }
  const accepts: PaymentTerm[] = [];
  for (let index = 0; index < rawAccepts.length; index += 1) {
    accepts.push(parsePaymentTermInternal(rawAccepts[index], index, unknownBudget));
  }
  return {
    x402Version: 2,
    resource,
    accepts,
    // Code-added selection. Not present in the server header.
    selected: selectBaseUsdcTerm(accepts),
  };
}

/**
 * Full bound validation of a decoded live 402 challenge, reusing
 * the exact price-check parsers. The resource metadata bounds
 * (description, service name, icon URL, tags, MIME type, URL),
 * the accepts count bound, every accept term bound (scheme,
 * network, amount digits, asset, payee, timeout, and extra depth,
 * nodes, and serialized size), including non-selected accepts,
 * and the shared unknown-field bounds at the top level, in the
 * resource, and in every accept are all enforced. The live
 * signing hook runs this before signing is attempted, so a
 * challenge that grows oversized
 * metadata or extra options between the price check and the live
 * call is refused before signing, exactly as the price check
 * would have refused it. Internal: not part of the public index.
 */
export function validatePaymentRequiredChallenge(challenge: unknown): {
  resource: PaymentResource;
  accepts: PaymentTerm[];
} {
  try {
    if (!isRecord(challenge)) {
      throw new PaymentTermsError("Live 402 challenge is malformed; signing refused");
    }
    const version: unknown = challenge.x402Version;
    if (version !== 2) {
      throw new PaymentTermsError("Live 402 challenge is malformed; signing refused");
    }
    const unknownBudget = newUnknownFieldBudget();
    validateUnknownFields(
      challenge,
      PAYMENT_CHALLENGE_FIELDS,
      "402 terms",
      unknownBudget,
    );
    const resource = parseResource(challenge.resource, unknownBudget);
    const rawAccepts: unknown = challenge.accepts;
    if (!Array.isArray(rawAccepts) || rawAccepts.length === 0) {
      throw new PaymentTermsError("Live 402 challenge is malformed; signing refused");
    }
    if (rawAccepts.length > MAX_PAYMENT_ACCEPTS) {
      throw new PaymentTermsError(
        `402 terms contain more than ${MAX_PAYMENT_ACCEPTS} payment options`,
      );
    }
    const accepts: PaymentTerm[] = [];
    for (let index = 0; index < rawAccepts.length; index += 1) {
      accepts.push(parsePaymentTermInternal(rawAccepts[index], index, unknownBudget));
    }
    return { resource, accepts };
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("Live 402 challenge is malformed; signing refused");
  }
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

const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function normalizeCallerHeader(
  rawName: unknown,
  rawValue: unknown,
): { name: string; value: string } | undefined {
  if (typeof rawName !== "string") {
    throw new PaymentTermsError("Caller request headers are malformed");
  }
  // Trim only for the payment-name check, matching the agent header
  // snapshot: a whitespace-padded payment header is stripped, while
  // a padded non-payment name is refused below instead of being
  // trimmed and sent.
  if (PAYMENT_HEADER_NAMES.has(rawName.trim().toLowerCase())) return undefined;
  if (
    rawName.length === 0 ||
    rawName.length > MAX_CALLER_HEADER_NAME_CHARS ||
    !HEADER_NAME.test(rawName) ||
    typeof rawValue !== "string" ||
    rawValue.length > MAX_CALLER_HEADER_VALUE_CHARS ||
    /[\u0000-\u0008\u000a-\u001f\u007f]/.test(rawValue)
  ) {
    throw new PaymentTermsError("Caller request headers are malformed");
  }
  return { name: rawName, value: rawValue };
}

/**
 * Remove caller-supplied payment headers. A payment-signature header
 * is a bearer payment authorization: only the internal live fetch may
 * add one, after authorization and exact-quote re-checking. Price
 * checks and dry-runs must never forward a caller-supplied one.
 * Header names are trimmed before the payment-name check, so a name
 * padded with whitespace cannot slip past stripping. The remaining
 * rules match the agent header snapshot: at most 100 headers, plain
 * record input with no symbol or non-enumerable properties, names
 * of at most 256 characters with no padding, values of at most
 * 8192 characters with no control characters, and duplicate
 * case-variant names refused instead of combined. All refusals use
 * a fixed error with no caller text copied into it.
 */
export function stripPaymentHeaders(
  headers: Record<string, string>,
): Record<string, string> {
  try {
    if (!isRecord(headers)) {
      throw new PaymentTermsError("Caller request headers are malformed");
    }
    const prototype = Object.getPrototypeOf(headers) as unknown;
    const keys = collectOwnEnumerableKeys(headers, MAX_CALLER_HEADERS);
    const names = Object.getOwnPropertyNames(headers);
    const symbols = Object.getOwnPropertySymbols(headers);
    if (
      (prototype !== Object.prototype && prototype !== null) ||
      symbols.length > 0 ||
      names.length !== keys.length
    ) {
      throw new PaymentTermsError("Caller request headers are malformed");
    }
    const stripped: Record<string, string> = {};
    const seen = new Set<string>();
    for (const rawName of keys) {
      const normalized = normalizeCallerHeader(rawName, headers[rawName]);
      if (!normalized) continue;
      const lowerName = normalized.name.toLowerCase();
      if (seen.has(lowerName)) {
        throw new PaymentTermsError("Caller request headers are malformed");
      }
      seen.add(lowerName);
      Object.defineProperty(stripped, normalized.name, {
        value: normalized.value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return stripped;
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("Caller request headers are malformed");
  }
}

function stripPaymentHeadersFromInit(init: RequestInit): RequestInit {
  try {
    if (!isRecord(init)) {
      throw new PaymentTermsError("Caller request options are malformed");
    }
    const rawHeaders: unknown = init.headers;
    if (rawHeaders === undefined) return init;
    const headers = new Headers();
    const seen = new Set<string>();
    let count = 0;
    const append = (rawName: unknown, rawValue: unknown): void => {
      count += 1;
      if (count > MAX_CALLER_HEADERS) {
        throw new PaymentTermsError("Caller request headers are malformed");
      }
      const normalized = normalizeCallerHeader(rawName, rawValue);
      if (!normalized) return;
      const lowerName = normalized.name.toLowerCase();
      if (seen.has(lowerName)) {
        throw new PaymentTermsError("Caller request headers are malformed");
      }
      seen.add(lowerName);
      headers.append(normalized.name, normalized.value);
    };
    if (typeof Headers !== "undefined" && rawHeaders instanceof Headers) {
      rawHeaders.forEach((value, name) => append(name, value));
    } else if (Array.isArray(rawHeaders)) {
      if (rawHeaders.length > MAX_CALLER_HEADERS) {
        throw new PaymentTermsError("Caller request headers are malformed");
      }
      for (let index = 0; index < rawHeaders.length; index += 1) {
        const pair: unknown = rawHeaders[index];
        if (!Array.isArray(pair) || pair.length !== 2) {
          throw new PaymentTermsError("Caller request headers are malformed");
        }
        append(pair[0], pair[1]);
      }
    } else if (isRecord(rawHeaders)) {
      const record = stripPaymentHeaders(rawHeaders as Record<string, string>);
      for (const name of collectOwnEnumerableKeys(record, MAX_CALLER_HEADERS)) {
        append(name, record[name]);
      }
    } else {
      throw new PaymentTermsError("Caller request headers are malformed");
    }
    return { ...init, headers };
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("Caller request headers are malformed");
  }
}

export interface FetchPaymentTermsOptions extends HttpLimits {
  serviceId?: string;
}

/**
 * Price check without paying. Sends the real request unpaid, expects
 * HTTP 402, validates the terms at runtime, and binds the resource to
 * the requested endpoint and service. Caller headers follow the
 * agent snapshot rules and payment headers are stripped before the
 * request; duplicate case-variant or padded non-payment names are
 * refused before any fetch. This helper holds no private key, so
 * the raw-header key leak check lives in the agent live paths.
 * This is free.
 */
export async function fetchPaymentTerms(
  endpoint: string,
  init: RequestInit = {},
  fetchFn: typeof fetch = fetch,
  options: FetchPaymentTermsOptions = {},
): Promise<PaymentTerms> {
  let serviceId: string | undefined;
  let timeoutMs: number | undefined;
  let maxResponseBytes: number | undefined;
  try {
    if (!isRecord(options)) {
      throw new PaymentTermsError("Payment terms request options are malformed");
    }
    const rawServiceId: unknown = options.serviceId;
    const rawTimeout: unknown = options.timeoutMs;
    const rawMaxBytes: unknown = options.maxResponseBytes;
    if (rawServiceId !== undefined && typeof rawServiceId !== "string") {
      throw new PaymentTermsError("Payment terms request options are malformed");
    }
    if (rawTimeout !== undefined && typeof rawTimeout !== "number") {
      throw new PaymentTermsError("Payment terms request options are malformed");
    }
    if (rawMaxBytes !== undefined && typeof rawMaxBytes !== "number") {
      throw new PaymentTermsError("Payment terms request options are malformed");
    }
    serviceId = rawServiceId;
    timeoutMs = rawTimeout;
    maxResponseBytes = rawMaxBytes;
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("Payment terms request options are malformed");
  }
  if (typeof fetchFn !== "function") {
    throw new PaymentTermsError("Payment terms request fetch is malformed");
  }
  const binding: ExpectedPaymentBinding = {
    endpoint,
    ...(serviceId ? { serviceId } : {}),
  };
  assertResourceBinding(endpoint, binding);
  const cleanInit = stripPaymentHeadersFromInit(init);
  const limits = resolveHttpLimits({
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
  });
  let response: Response;
  try {
    response = await boundedFetch(fetchFn, limits)(endpoint, cleanInit);
  } catch (error) {
    if (
      error instanceof HttpTimeoutError ||
      error instanceof ResponseTooLargeError ||
      error instanceof HttpRedirectError ||
      error instanceof PaymentTermsError
    ) {
      throw error;
    }
    if (error instanceof HttpFetchError) {
      throw new PaymentTermsError("Payment terms request failed");
    }
    throw new PaymentTermsError("Payment terms request failed");
  }
  if (response.status !== 402) {
    throw new PaymentTermsError(
      `Expected HTTP 402 from unpaid price check, got HTTP ${response.status}`,
    );
  }
  const header = response.headers.get("payment-required");
  if (!header) throw new PaymentTermsError("402 response has no payment-required header");
  return decodePaymentRequired(header, binding);
}

type PaymentResponseFrame =
  | { kind: "value"; value: unknown; depth: number; assign: (value: unknown) => void }
  | {
      kind: "child";
      parent: Record<string, unknown> | unknown[];
      key: string | number;
      depth: number;
      assign: (value: unknown) => void;
    }
  | { kind: "exit"; value: object };

/**
 * Iteratively clone a payment response under fixed depth, node, key,
 * string, and total character bounds. Child counts are checked
 * against the reserved node budget before frames are pushed, object
 * keys are iterated lazily with an early stop, and each child value
 * is read exactly once. Getters, proxies, cycles, non-plain objects,
 * deep objects, and huge objects all return null instead of throwing
 * or overflowing the stack. The clone is detached from the input.
 */
function snapshotPaymentResponse(value: unknown): Record<string, unknown> | null {
  let result: Record<string, unknown> | undefined;
  let reservedNodes = 1;
  let totalChars = 0;
  const addChars = (chars: number): boolean => {
    totalChars += chars;
    return totalChars <= MAX_PAYMENT_RESPONSE_HEADER_CHARS;
  };
  const path = new Set<object>();
  const stack: PaymentResponseFrame[] = [
    {
      kind: "value",
      value,
      depth: 0,
      assign: (cloned) => {
        result = cloned as Record<string, unknown>;
      },
    },
  ];
  try {
    while (stack.length > 0) {
      const frame = stack.pop() as PaymentResponseFrame;
      if (frame.kind === "exit") {
        path.delete(frame.value);
        continue;
      }
      const item =
        frame.kind === "child"
          ? (frame.parent as Record<string | number, unknown>)[frame.key]
          : frame.value;
      if (frame.depth > MAX_PAYMENT_RESPONSE_DEPTH) return null;
      if (frame.depth === 0 && !isRecord(item)) return null;
      if (
        item === undefined ||
        item === null ||
        typeof item === "boolean"
      ) {
        frame.assign(item);
        continue;
      }
      if (typeof item === "string") {
        if (item.length > 8_192 || !addChars(item.length)) return null;
        frame.assign(item);
        continue;
      }
      if (typeof item === "number") {
        if (!Number.isFinite(item)) return null;
        frame.assign(item);
        continue;
      }
      if (Array.isArray(item) || isRecord(item)) {
        if (!Array.isArray(item)) {
          const prototype = Object.getPrototypeOf(item) as unknown;
          if (prototype !== Object.prototype && prototype !== null) return null;
        }
        if (path.has(item)) return null;
        const remainingNodes = MAX_PAYMENT_RESPONSE_NODES - reservedNodes;
        let keys: string[] | undefined;
        let childCount: number;
        if (Array.isArray(item)) {
          childCount = item.length;
          if (childCount > remainingNodes) return null;
          try {
            keys = collectOwnEnumerableKeys(item, childCount);
          } catch {
            return null;
          }
          if (
            keys.length !== childCount ||
            keys.some(
              (key) =>
                key.length > 10 ||
                !/^(0|[1-9]\d*)$/.test(key) ||
                Number(key) >= childCount,
            )
          ) {
            return null;
          }
        } else {
          try {
            keys = collectOwnEnumerableKeys(item, remainingNodes);
          } catch {
            return null;
          }
          childCount = keys.length;
          for (const key of keys) {
            if (key.length > 256 || !addChars(key.length)) return null;
          }
        }
        if (childCount > 0 && frame.depth >= MAX_PAYMENT_RESPONSE_DEPTH) return null;
        reservedNodes += childCount;
        const clone: Record<string, unknown> | unknown[] = Array.isArray(item)
          ? new Array<unknown>(childCount)
          : {};
        frame.assign(clone);
        path.add(item);
        stack.push({ kind: "exit", value: item });
        for (let index = childCount - 1; index >= 0; index -= 1) {
          if (Array.isArray(item)) {
            const childIndex = index;
            stack.push({
              kind: "child",
              parent: item,
              key: childIndex,
              depth: frame.depth + 1,
              assign: (child) => {
                (clone as unknown[])[childIndex] = child;
              },
            });
          } else {
            const key = (keys as string[])[index] as string;
            stack.push({
              kind: "child",
              parent: item,
              key,
              depth: frame.depth + 1,
              assign: (child) => {
                Object.defineProperty(clone, key, {
                  value: child,
                  enumerable: true,
                  writable: true,
                  configurable: true,
                });
              },
            });
          }
        }
        continue;
      }
      return null;
    }
  } catch {
    return null;
  }
  return result ?? null;
}

/**
 * Decode a payment-response header. This function is total: a missing
 * or empty header returns undefined, and every other failure,
 * including an oversized header, invalid base64, invalid JSON, a
 * non-boolean success field, or a response beyond the depth, node,
 * key, string, or character bounds, returns the malformed marker.
 * The header character cap is checked before trimming, regex, or
 * decoding. Server error text inside a well-formed response is data
 * in the returned object only; it is never copied into an error.
 */
export function decodePaymentResponse(headerValue: string | null): unknown {
  try {
    if (headerValue === null || headerValue === undefined) return undefined;
    if (typeof headerValue !== "string") return { malformed: true };
    if (headerValue.length === 0) return undefined;
    if (headerValue.length > MAX_PAYMENT_RESPONSE_HEADER_CHARS) {
      return { malformed: true };
    }
    const compact = headerValue.trim();
    if (compact.length === 0 || !BASE64.test(compact)) return { malformed: true };
    const parsed = JSON.parse(
      Buffer.from(compact, "base64").toString("utf8"),
    ) as unknown;
    const snapshot = snapshotPaymentResponse(parsed);
    if (!snapshot || typeof snapshot.success !== "boolean") {
      return { malformed: true };
    }
    return snapshot;
  } catch {
    return { malformed: true };
  }
}

const TX_HASH = /^0x[0-9a-fA-F]{64}$/;
const ZERO_TX_HASH = `0x${"0".repeat(64)}`;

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

function isBoundedAddress(value: unknown): value is string {
  return typeof value === "string" && value.length === 42 && EVM_ADDRESS.test(value);
}

function addressFieldMatches(values: unknown[], expected: string): boolean {
  return values.every(
    (value) => isBoundedAddress(value) && value.toLowerCase() === expected.toLowerCase(),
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

interface QuoteSnapshot {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  resourceUrl: string;
}

function snapshotQuote(quote: AuthorizedQuote): QuoteSnapshot | null {
  try {
    if (!isRecord(quote)) return null;
    const term: unknown = quote.term;
    const resourceUrl: unknown = quote.resourceUrl;
    if (!isRecord(term)) return null;
    const scheme: unknown = term.scheme;
    const network: unknown = term.network;
    const amount: unknown = term.amount;
    const asset: unknown = term.asset;
    const payTo: unknown = term.payTo;
    if (
      typeof scheme !== "string" ||
      scheme.length === 0 ||
      scheme.length > MAX_PAYMENT_SCHEME_CHARS ||
      !PAYMENT_SCHEME.test(scheme) ||
      typeof network !== "string" ||
      network.length === 0 ||
      network.length > MAX_PAYMENT_NETWORK_CHARS ||
      !CAIP2_NETWORK.test(network) ||
      typeof amount !== "string" ||
      amount.length === 0 ||
      amount.length > MAX_PAYMENT_AMOUNT_DIGITS ||
      !/^\d+$/.test(amount) ||
      !/[1-9]/.test(amount) ||
      !isBoundedAddress(asset) ||
      !isBoundedAddress(payTo) ||
      typeof resourceUrl !== "string" ||
      resourceUrl.length === 0 ||
      resourceUrl.length > MAX_PAYMENT_RESOURCE_URL_CHARS
    ) {
      return null;
    }
    return { scheme, network, amount, asset, payTo, resourceUrl };
  } catch {
    return null;
  }
}

/**
 * Settlement proof bound to the authorized quote. A bare success flag
 * proves nothing: the response must be a bounded plain JSON object
 * reporting success with no non-empty error field of any type, on the
 * exact quoted network, with one well-formed non-zero transaction
 * hash. Every alias field present must agree with the other aliases
 * and with the quote: payer, amount, asset, payee, scheme, chain, and
 * resource. Anything missing, mismatched, deep, huge, or supplied
 * through throwing getters or proxies is not settlement proof, so the
 * caller holds the spend as signed-settlement-unknown and withholds
 * the data. This function never throws.
 *
 * Residual trust, stated exactly: this checks the facilitator payment
 * response for internal consistency with the quote. It does not
 * independently verify the transaction on chain, so a facilitator or
 * portal that fabricates a consistent response with an invented
 * non-zero hash would pass. Optional alias fields bind only when the
 * response carries them: an absent amount, asset, payee, scheme,
 * chain, or resource field is not evidence for that binding, and an
 * absent payer field does not bind the payer even when payerAddress
 * is supplied. Reconcile against the wallet or chain before treating
 * large amounts as final.
 */
export function paymentResponseProvesSettlement(
  paymentResponse: unknown,
  quote: AuthorizedQuote,
  payerAddress?: string,
): boolean {
  try {
    const snapshot = snapshotPaymentResponse(paymentResponse);
    const quoted = snapshotQuote(quote);
    if (!snapshot || !quoted || snapshot.success !== true) return false;
    if (payerAddress !== undefined && !isBoundedAddress(payerAddress)) return false;
    for (const field of ["errorReason", "error", "errorMessage"] as const) {
      if (hasNonEmptyErrorValue(snapshot[field])) return false;
    }
    if (snapshot.network !== quoted.network) return false;

    const hashes = presentFields(snapshot, ["transaction", "txHash", "transactionHash"]);
    if (hashes.length === 0) return false;
    if (
      !hashes.every(
        (hash) =>
          typeof hash === "string" && hash.length === 66 && TX_HASH.test(hash),
      )
    ) {
      return false;
    }
    const distinctHashes = new Set(
      (hashes as string[]).map((hash) => hash.toLowerCase()),
    );
    if (distinctHashes.size !== 1 || distinctHashes.has(ZERO_TX_HASH)) return false;

    const payers = presentFields(snapshot, ["payer", "payerAddress", "from"]);
    if (payers.length > 0) {
      if (!payers.every((payer) => isBoundedAddress(payer))) return false;
      const distinctPayers = new Set(
        (payers as string[]).map((payer) => payer.toLowerCase()),
      );
      if (distinctPayers.size !== 1) return false;
      if (payerAddress && !addressFieldMatches(payers, payerAddress)) return false;
    }

    const amounts = presentFields(snapshot, ["amount", "amountAtomic", "value"]);
    for (const amount of amounts) {
      if (typeof amount === "string") {
        if (
          amount.length === 0 ||
          amount.length > MAX_PAYMENT_AMOUNT_DIGITS ||
          !/^\d+$/.test(amount) ||
          BigInt(amount) !== BigInt(quoted.amount)
        ) {
          return false;
        }
      } else if (typeof amount === "number") {
        if (!Number.isSafeInteger(amount) || BigInt(amount) !== BigInt(quoted.amount)) {
          return false;
        }
      } else {
        return false;
      }
    }

    if (
      !addressFieldMatches(
        presentFields(snapshot, ["asset", "token", "tokenAddress"]),
        quoted.asset,
      )
    ) {
      return false;
    }
    if (
      !addressFieldMatches(
        presentFields(snapshot, ["payTo", "payee", "recipient", "to"]),
        quoted.payTo,
      )
    ) {
      return false;
    }

    const schemes = presentFields(snapshot, ["scheme"]);
    if (!schemes.every((scheme) => scheme === quoted.scheme)) return false;

    const resources = presentFields(snapshot, ["resource", "resourceUrl", "url"]);
    for (const resource of resources) {
      const resourceUrl = isRecord(resource) ? resource.url : resource;
      if (
        typeof resourceUrl !== "string" ||
        resourceUrl.length > MAX_PAYMENT_RESOURCE_URL_CHARS ||
        resourceUrl !== quoted.resourceUrl
      ) {
        return false;
      }
    }

    const chainIds = presentFields(snapshot, ["chainId", "networkId"]);
    const expectedChainId =
      quoted.network.startsWith("eip155:") &&
      /^\d{1,20}$/.test(quoted.network.slice("eip155:".length))
        ? Number(quoted.network.slice("eip155:".length))
        : undefined;
    for (const chainId of chainIds) {
      const parsed =
        typeof chainId === "string" &&
        chainId.length > 0 &&
        chainId.length <= 20 &&
        /^\d+$/.test(chainId)
          ? Number(chainId)
          : chainId;
      if (
        expectedChainId === undefined ||
        typeof parsed !== "number" ||
        !Number.isSafeInteger(parsed) ||
        parsed !== expectedChainId
      ) {
        return false;
      }
    }

    return true;
  } catch {
    return false;
  }
}

type StableFrame =
  | { kind: "literal"; literal: string }
  | { kind: "value"; value: unknown; depth: number }
  | {
      kind: "child";
      parent: Record<string, unknown> | unknown[];
      key: string | number;
      depth: number;
    }
  | { kind: "exit"; value: object };

/**
 * Iterative stable stringify with the same depth, reserved node, key,
 * string, and serialized size bounds as payment extra parsing. Child
 * counts are checked against the remaining node budget before frames
 * are pushed, object keys are iterated lazily with an early stop and
 * length-checked before sorting or stringifying, and each child value
 * is read exactly once. Quote matching can therefore never overflow
 * the stack or materialize a huge extra; exceeding a bound is a clean
 * PaymentTermsError, and paymentTermMatchesQuote treats it as a
 * mismatch.
 */
function stableStringify(value: unknown): string {
  let reservedNodes = 1;
  const parts: string[] = [];
  let length = 0;
  const push = (part: string): void => {
    length += part.length;
    if (length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
      throw new PaymentTermsError(
        `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
      );
    }
    parts.push(part);
  };
  const path = new Set<object>();
  const stack: StableFrame[] = [{ kind: "value", value, depth: 0 }];
  try {
    while (stack.length > 0) {
      const frame = stack.pop() as StableFrame;
      if (frame.kind === "literal") {
        push(frame.literal);
        continue;
      }
      if (frame.kind === "exit") {
        path.delete(frame.value);
        continue;
      }
      const item =
        frame.kind === "child"
          ? (frame.parent as Record<string | number, unknown>)[frame.key]
          : frame.value;
      if (frame.depth > MAX_PAYMENT_EXTRA_DEPTH) {
        throw new PaymentTermsError(
          `Payment extra exceeds the depth limit of ${MAX_PAYMENT_EXTRA_DEPTH}`,
        );
      }
      if (item === null || typeof item === "boolean") {
        push(JSON.stringify(item));
        continue;
      }
      if (typeof item === "string") {
        if (
          item.length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS ||
          length + item.length + 2 > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS
        ) {
          throw new PaymentTermsError(
            `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
          );
        }
        push(JSON.stringify(item));
        continue;
      }
      if (typeof item === "number") {
        if (!Number.isFinite(item)) {
          throw new PaymentTermsError("Payment extra contains a non-finite number");
        }
        push(JSON.stringify(item));
        continue;
      }
      if (Array.isArray(item) || isRecord(item)) {
        if (!Array.isArray(item)) {
          const prototype = Object.getPrototypeOf(item) as unknown;
          if (prototype !== Object.prototype && prototype !== null) {
            throw new PaymentTermsError("Payment extra contains a non-plain object");
          }
        }
        if (path.has(item)) {
          throw new PaymentTermsError("Payment extra contains a circular reference");
        }
        const remainingNodes = MAX_PAYMENT_EXTRA_NODES - reservedNodes;
        let keys: string[] | undefined;
        let childCount: number;
        if (Array.isArray(item)) {
          childCount = item.length;
          if (childCount > remainingNodes) {
            throw new PaymentTermsError(
              `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_NODES} node limit`,
            );
          }
          try {
            keys = collectOwnEnumerableKeys(item, childCount);
          } catch (error) {
            if (error instanceof BoundedValueError) {
              throw new PaymentTermsError(
                "Payment extra contains array properties JSON cannot carry",
              );
            }
            throw error;
          }
          if (
            keys.length !== childCount ||
            keys.some(
              (key) =>
                key.length > 10 ||
                !/^(0|[1-9]\d*)$/.test(key) ||
                Number(key) >= childCount,
            )
          ) {
            throw new PaymentTermsError(
              "Payment extra contains array properties JSON cannot carry",
            );
          }
        } else {
          try {
            keys = collectOwnEnumerableKeys(item, remainingNodes);
          } catch (error) {
            if (error instanceof BoundedValueError) {
              throw new PaymentTermsError(
                `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_NODES} node limit`,
              );
            }
            throw error;
          }
          childCount = keys.length;
          let keyChars = 0;
          for (const key of keys) {
            if (key.length > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
              throw new PaymentTermsError(
                `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
              );
            }
            keyChars += key.length + 3;
            if (keyChars > MAX_PAYMENT_EXTRA_SERIALIZED_CHARS) {
              throw new PaymentTermsError(
                `Payment extra exceeds the ${MAX_PAYMENT_EXTRA_SERIALIZED_CHARS} character serialized limit`,
              );
            }
          }
          keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
        }
        if (childCount > 0 && frame.depth >= MAX_PAYMENT_EXTRA_DEPTH) {
          throw new PaymentTermsError(
            `Payment extra exceeds the depth limit of ${MAX_PAYMENT_EXTRA_DEPTH}`,
          );
        }
        reservedNodes += childCount;
        path.add(item);
        stack.push({ kind: "exit", value: item });
        if (Array.isArray(item)) {
          stack.push({ kind: "literal", literal: "]" });
          for (let index = childCount - 1; index >= 0; index -= 1) {
            stack.push({ kind: "child", parent: item, key: index, depth: frame.depth + 1 });
            if (index > 0) stack.push({ kind: "literal", literal: "," });
          }
          stack.push({ kind: "literal", literal: "[" });
        } else {
          const sortedKeys = keys as string[];
          stack.push({ kind: "literal", literal: "}" });
          for (let index = childCount - 1; index >= 0; index -= 1) {
            const key = sortedKeys[index] as string;
            stack.push({ kind: "child", parent: item, key, depth: frame.depth + 1 });
            stack.push({ kind: "literal", literal: `${JSON.stringify(key)}:` });
            if (index > 0) stack.push({ kind: "literal", literal: "," });
          }
          stack.push({ kind: "literal", literal: "{" });
        }
        continue;
      }
      throw new PaymentTermsError("Payment extra contains a value JSON cannot carry");
    }
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("Payment extra is malformed");
  }
  return parts.join("");
}

function snapshotAuthorizedQuote(quote: AuthorizedQuote): AuthorizedQuote | null {
  try {
    if (!isRecord(quote)) return null;
    const serviceId: unknown = quote.serviceId;
    const endpoint: unknown = quote.endpoint;
    const resourceUrl: unknown = quote.resourceUrl;
    const term: unknown = quote.term;
    if (
      typeof serviceId !== "string" ||
      serviceId.length === 0 ||
      serviceId.length > 256 ||
      /\s/.test(serviceId) ||
      typeof endpoint !== "string" ||
      endpoint.length === 0 ||
      endpoint.length > MAX_PAYMENT_RESOURCE_URL_CHARS ||
      typeof resourceUrl !== "string" ||
      resourceUrl.length === 0 ||
      resourceUrl.length > MAX_PAYMENT_RESOURCE_URL_CHARS
    ) {
      return null;
    }
    return {
      serviceId,
      endpoint,
      resourceUrl,
      term: parsePaymentTerm(term),
    };
  } catch {
    return null;
  }
}

/**
 * Exact quote match. Every field that decides where money goes must
 * equal the authorized quote: scheme, network, asset, amount, payee,
 * timeout, and extra. Candidate and quote fields are snapshotted
 * once and length-checked before comparison, and any malformed,
 * huge, deep, or getter-supplied value is a mismatch, never a crash.
 * Resource and service are checked in the signing hook, which
 * receives the full payment-required challenge.
 */
export function paymentTermMatchesQuote(
  candidate: PaymentTerm | PaymentRequirements,
  quote: AuthorizedQuote,
): boolean {
  try {
    const quoted = snapshotAuthorizedQuote(quote);
    if (!quoted || !isRecord(candidate)) return false;
    const scheme: unknown = candidate.scheme;
    const network: unknown = candidate.network;
    const amount: unknown = candidate.amount;
    const asset: unknown = candidate.asset;
    const payTo: unknown = candidate.payTo;
    const maxTimeoutSeconds: unknown = candidate.maxTimeoutSeconds;
    const extra: unknown = candidate.extra;
    if (
      typeof scheme !== "string" ||
      scheme.length > MAX_PAYMENT_SCHEME_CHARS ||
      typeof network !== "string" ||
      network.length > MAX_PAYMENT_NETWORK_CHARS ||
      typeof amount !== "string" ||
      amount.length === 0 ||
      amount.length > MAX_PAYMENT_AMOUNT_DIGITS ||
      !isBoundedAddress(asset) ||
      !isBoundedAddress(payTo) ||
      typeof maxTimeoutSeconds !== "number" ||
      !Number.isSafeInteger(maxTimeoutSeconds)
    ) {
      return false;
    }
    const candidateExtra = extra === undefined || extra === null ? {} : extra;
    if (!isRecord(candidateExtra)) return false;
    let extraMatches = false;
    try {
      extraMatches =
        stableStringify(candidateExtra) === stableStringify(quoted.term.extra);
    } catch {
      extraMatches = false;
    }
    return (
      scheme === quoted.term.scheme &&
      network === quoted.term.network &&
      asset.toLowerCase() === quoted.term.asset.toLowerCase() &&
      amount === quoted.term.amount &&
      payTo.toLowerCase() === quoted.term.payTo.toLowerCase() &&
      maxTimeoutSeconds === quoted.term.maxTimeoutSeconds &&
      extraMatches
    );
  } catch {
    return false;
  }
}

/**
 * Typed x402 policy bound to one authorized quote snapshot. A changed
 * amount, payee, scheme, asset, network, timeout, or extra at signing
 * time is filtered out, so the client has nothing it may sign. A
 * malformed quote or requirements list filters out everything.
 */
export function createExactQuotePolicy(quote: AuthorizedQuote): PaymentPolicy {
  const quoted = snapshotAuthorizedQuote(quote);
  return (x402Version, requirements) => {
    try {
      if (!quoted || x402Version !== 2 || !Array.isArray(requirements)) return [];
      if (requirements.length > MAX_PAYMENT_ACCEPTS) return [];
      const matches: PaymentRequirements[] = [];
      for (let index = 0; index < requirements.length; index += 1) {
        const requirement = requirements[index] as PaymentRequirements;
        if (paymentTermMatchesQuote(requirement, quoted)) matches.push(requirement);
      }
      return matches;
    } catch {
      return [];
    }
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
 * The fetch handed to the library refuses a 402 payment-required
 * header over the documented character cap before the library
 * decodes it, and the before-payment hook runs full challenge
 * bound validation, resource metadata and every accept included,
 * before signing is attempted.
 */
export async function createLiveFetch(
  privateKey: string,
  quote: AuthorizedQuote,
  options: CreateLiveFetchOptions = {},
): Promise<LiveFetchHandle> {
  if (
    typeof privateKey !== "string" ||
    privateKey.length !== 66 ||
    !/^0x[0-9a-fA-F]{64}$/.test(privateKey)
  ) {
    throw new Error("POCKET_PRIVATE_KEY must be a 0x-prefixed 32-byte hex key");
  }
  const quoted = snapshotAuthorizedQuote(quote);
  if (!quoted) {
    throw new PaymentTermsError("Authorized quote is malformed; signing refused");
  }
  let fetchFn: typeof fetch = fetch;
  let timeoutMs: number | undefined;
  let maxResponseBytes: number | undefined;
  try {
    if (!isRecord(options)) {
      throw new PaymentTermsError("Live fetch options are malformed; signing refused");
    }
    const rawFetch: unknown = options.fetchFn;
    const rawTimeout: unknown = options.timeoutMs;
    const rawMaxBytes: unknown = options.maxResponseBytes;
    if (rawFetch !== undefined && typeof rawFetch !== "function") {
      throw new PaymentTermsError("Live fetch options are malformed; signing refused");
    }
    if (rawTimeout !== undefined && typeof rawTimeout !== "number") {
      throw new PaymentTermsError("Live fetch options are malformed; signing refused");
    }
    if (rawMaxBytes !== undefined && typeof rawMaxBytes !== "number") {
      throw new PaymentTermsError("Live fetch options are malformed; signing refused");
    }
    if (rawFetch !== undefined) fetchFn = rawFetch as typeof fetch;
    timeoutMs = rawTimeout;
    maxResponseBytes = rawMaxBytes;
  } catch (error) {
    if (error instanceof PaymentTermsError) throw error;
    throw new PaymentTermsError("Live fetch options are malformed; signing refused");
  }
  assertResourceBinding(quoted.resourceUrl, {
    endpoint: quoted.endpoint,
    serviceId: quoted.serviceId,
  });
  const limits = resolveHttpLimits({
    ...(timeoutMs !== undefined ? { timeoutMs } : {}),
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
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
        maxAmountPerPayment: quoted.term.amount,
      },
    ],
  });
  client.registerPolicy(createExactQuotePolicy(quoted));
  client.onBeforePaymentCreation(async (context) => {
    const refuse = (reason: string) => {
      state.refusedBeforeSigning = true;
      state.refusalReason = reason;
      return { abort: true as const, reason };
    };
    let challengeResourceUrl: string;
    let selected: unknown;
    try {
      const challenge: unknown = context.paymentRequired;
      selected = context.selectedRequirements;
      // Full challenge bound validation, reusing the price-check
      // parsers, before signingAttempted is set: oversized
      // resource metadata, too many accepts, oversized
      // non-selected accept terms or extras, and unknown fields
      // beyond the shared bounds at any level are refused here
      // exactly as the price check would refuse them.
      const validated = validatePaymentRequiredChallenge(challenge);
      challengeResourceUrl = validated.resource.url;
      // The selected requirements must also parse inside every
      // documented term bound, not only match the quote fields.
      parsePaymentTerm(selected);
    } catch {
      return refuse(
        "Live 402 challenge does not exactly match the authorized quote; signing refused",
      );
    }
    const mismatch =
      challengeResourceUrl.length > MAX_PAYMENT_RESOURCE_URL_CHARS ||
      challengeResourceUrl !== quoted.resourceUrl ||
      !paymentTermMatchesQuote(selected as PaymentRequirements, quoted);
    if (mismatch) {
      return refuse(
        "Live 402 challenge does not exactly match the authorized quote; signing refused",
      );
    }
    try {
      assertResourceBinding(challengeResourceUrl, {
        endpoint: quoted.endpoint,
        serviceId: quoted.serviceId,
      });
    } catch {
      return refuse(
        "Live 402 resource is not bound to the authorized service and endpoint; signing refused",
      );
    }
    state.signingAttempted = true;
    return undefined;
  });
  client.onAfterPaymentCreation(async () => {
    state.signed = true;
  });

  const underlying = boundedFetch(fetchFn, limits);
  // Guard the fetch handed to the x402 library: a 402 response
  // whose payment-required header exceeds the documented character
  // cap is refused here, before the library decodes it, exactly as
  // the price check refuses it. Without this the library would
  // decode an unbounded header the price check never accepted.
  const guardedFetch = (async (input: FetchInput, init: RequestInit = {}) => {
    const response = await underlying(input, init);
    let status: number;
    let header: string | null;
    try {
      status = response.status;
      header =
        status === 402 ? response.headers.get("payment-required") : null;
    } catch {
      throw new PaymentTermsError("Live 402 response is malformed; signing refused");
    }
    if (header !== null && header.length > MAX_PAYMENT_REQUIRED_HEADER_CHARS) {
      if (!state.signingAttempted) {
        state.refusedBeforeSigning = true;
        state.refusalReason =
          "Live 402 payment-required header exceeds the documented size limit; signing refused";
      }
      throw new PaymentTermsError(
        `402 payment-required header exceeds the ${MAX_PAYMENT_REQUIRED_HEADER_CHARS} character limit`,
      );
    }
    return response;
  }) as typeof fetch;
  return {
    fetch: wrapFetchWithPayment(guardedFetch, client) as typeof fetch,
    state,
    payerAddress: account.address,
  };
}
