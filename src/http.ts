export type FetchInput = string | URL | Request;

export interface HttpLimits {
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export const DEFAULT_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 1_048_576;
/** Largest delay setTimeout accepts without overflowing to 1 ms. */
export const MAX_TIMEOUT_MS = 2_147_483_647;
export const MAX_HTTP_REQUEST_URL_CHARS = 8_192;

export class HttpTimeoutError extends Error {
  readonly code = "HTTP_TIMEOUT";
  constructor(timeoutMs: number) {
    super(`HTTP request timed out after ${timeoutMs} ms`);
    this.name = "HttpTimeoutError";
  }
}

export class ResponseTooLargeError extends Error {
  readonly code = "HTTP_RESPONSE_TOO_LARGE";
  constructor(maxResponseBytes: number) {
    super(`HTTP response exceeded the ${maxResponseBytes} byte limit`);
    this.name = "ResponseTooLargeError";
  }
}

export class HttpRedirectError extends Error {
  readonly code = "HTTP_REDIRECT_REFUSED";
  constructor(message = "HTTP redirect refused; redirects are never followed") {
    super(message);
    this.name = "HttpRedirectError";
  }
}

/**
 * Fixed-message failure for a malformed fetch function, request, or
 * response, and for transport failures. The underlying error text is
 * never copied here: it can carry server-supplied or caller-supplied
 * text that an agent might read as instructions.
 */
export class HttpFetchError extends Error {
  readonly code = "HTTP_FETCH_FAILED";
  constructor(message = "HTTP request failed") {
    super(message);
    this.name = "HttpFetchError";
  }
}

const REDIRECT_STATUSES = new Set([300, 301, 302, 303, 305, 307, 308]);

/**
 * Total record check. Array.isArray throws on a revoked proxy, so
 * the check itself is guarded: a revoked proxy is simply not a
 * record, and callers refuse it with their fixed failure instead
 * of leaking a raw TypeError.
 */
function isRecord(value: unknown): value is Record<string, unknown> {
  try {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  } catch {
    return false;
  }
}

function requestUrl(input: FetchInput): URL | undefined {
  try {
    let raw: unknown;
    if (typeof input === "string") {
      raw = input;
    } else if (typeof URL !== "undefined" && input instanceof URL) {
      raw = input.href;
    } else if (typeof Request !== "undefined" && input instanceof Request) {
      raw = input.url;
    } else {
      return undefined;
    }
    if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_HTTP_REQUEST_URL_CHARS) {
      return undefined;
    }
    const url = new URL(raw);
    url.hash = "";
    return url;
  } catch {
    return undefined;
  }
}

export function resolveHttpLimits(limits: HttpLimits = {}): Required<HttpLimits> {
  let rawTimeout: unknown;
  let rawMaxBytes: unknown;
  try {
    if (!isRecord(limits)) throw new Error("HTTP limits are malformed");
    rawTimeout = limits.timeoutMs;
    rawMaxBytes = limits.maxResponseBytes;
  } catch (error) {
    if (error instanceof Error && error.message === "HTTP limits are malformed") throw error;
    throw new Error("HTTP limits are malformed");
  }
  const timeoutMs = rawTimeout === undefined ? DEFAULT_TIMEOUT_MS : rawTimeout;
  const maxResponseBytes =
    rawMaxBytes === undefined ? DEFAULT_MAX_RESPONSE_BYTES : rawMaxBytes;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("timeoutMs must be a positive finite number");
  }
  if (timeoutMs > MAX_TIMEOUT_MS) {
    throw new Error(
      `timeoutMs must not exceed ${MAX_TIMEOUT_MS} ms; larger values overflow the platform timer`,
    );
  }
  if (
    typeof maxResponseBytes !== "number" ||
    !Number.isSafeInteger(maxResponseBytes) ||
    maxResponseBytes <= 0
  ) {
    throw new Error("maxResponseBytes must be a positive safe integer");
  }
  return { timeoutMs, maxResponseBytes };
}

async function cancelQuietly(target: { cancel: () => unknown } | null | undefined): Promise<void> {
  if (!target) return;
  try {
    await target.cancel();
  } catch {
    // Cancellation is cleanup only. Its error text is never surfaced.
  }
}

async function readBoundedBytes(
  headers: Headers,
  body: ReadableStream<Uint8Array> | null,
  maxResponseBytes: number,
  signal?: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  let declared: string | null;
  try {
    declared = headers.get("content-length");
  } catch {
    throw new HttpFetchError("HTTP response is malformed");
  }
  if (declared !== null) {
    if (declared.length > 32) {
      await cancelQuietly(body);
      throw new ResponseTooLargeError(maxResponseBytes);
    }
    if (/^\d+$/.test(declared) && Number(declared) > maxResponseBytes) {
      await cancelQuietly(body);
      throw new ResponseTooLargeError(maxResponseBytes);
    }
  }
  if (!body) return new Uint8Array(new ArrayBuffer(0));
  let reader: ReadableStreamDefaultReader<Uint8Array>;
  try {
    reader = body.getReader();
  } catch {
    throw new HttpFetchError("HTTP response is malformed");
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  // If the deadline fires while a read is stalled, cancel the reader
  // so the underlying stream is released even when the fetch
  // implementation ignores the abort signal. The timeout race in the
  // caller rejects first; this finally path does the cleanup.
  const cancelOnAbort = () => {
    void cancelQuietly(reader);
  };
  if (signal) {
    if (signal.aborted) cancelOnAbort();
    else signal.addEventListener("abort", cancelOnAbort, { once: true });
  }
  try {
    for (;;) {
      let result: ReadableStreamReadResult<Uint8Array>;
      try {
        result = await reader.read();
      } catch (error) {
        if (signal?.aborted) throw error;
        throw new HttpFetchError("HTTP response body could not be read");
      }
      if (!isRecord(result) || typeof result.done !== "boolean") {
        throw new HttpFetchError("HTTP response is malformed");
      }
      if (result.done) break;
      const value: unknown = result.value;
      if (!(value instanceof Uint8Array)) {
        await cancelQuietly(reader);
        throw new HttpFetchError("HTTP response is malformed");
      }
      total += value.byteLength;
      if (total > maxResponseBytes) {
        await cancelQuietly(reader);
        throw new ResponseTooLargeError(maxResponseBytes);
      }
      chunks.push(value);
    }
  } finally {
    if (signal) signal.removeEventListener("abort", cancelOnAbort);
    if (signal?.aborted) await cancelQuietly(reader);
    try {
      reader.releaseLock();
    } catch {
      // Lock release is cleanup only.
    }
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

function combineSignals(
  callerSignal: AbortSignal | undefined,
  timeoutSignal: AbortSignal,
): AbortSignal {
  if (!callerSignal) return timeoutSignal;
  return AbortSignal.any([callerSignal, timeoutSignal]);
}

async function raceWithTimeout<T>(
  promise: Promise<T>,
  signal: AbortSignal,
  timeoutMs: number,
): Promise<T> {
  if (signal.aborted) throw new HttpTimeoutError(timeoutMs);
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(new HttpTimeoutError(timeoutMs));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([promise, aborted]);
  } finally {
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

function looksLikeRedirectRefusal(error: unknown): boolean {
  try {
    const messages: string[] = [];
    if (error instanceof Error && typeof error.message === "string") {
      messages.push(error.message.slice(0, 4_096));
      const cause: unknown = error.cause;
      if (cause instanceof Error && typeof cause.message === "string") {
        messages.push(cause.message.slice(0, 4_096));
      }
    }
    return /unexpected redirect/i.test(messages.join(" "));
  } catch {
    return false;
  }
}

/**
 * Wrap fetch with a deadline covering both the request and the full
 * response-body read, plus a hard response-size cap. The returned
 * Response is rebuilt from the bounded bytes so callers cannot bypass
 * the cap by streaming an unbounded body afterwards. Server status
 * text is dropped from the rebuilt response.
 *
 * Redirects are refused, never followed. This matters most for the
 * paid retry: a 307 or 308 would otherwise forward the
 * payment-signature header, a bearer payment authorization, to
 * whatever origin the redirect names. The timeout timer is
 * deliberately not unref'd: while a request is pending it must keep
 * the event loop alive so the deadline actually fires on Node 20 and
 * 22, instead of the process or test runner exiting first.
 *
 * A garbage fetch function, request input, request init, or returned
 * value fails with a fixed HttpFetchError. Transport error text is
 * never copied into the thrown error.
 */
export function boundedFetch(
  fetchFn: typeof fetch,
  limits: HttpLimits = {},
): typeof fetch {
  if (typeof fetchFn !== "function") {
    throw new HttpFetchError("HTTP fetch function is malformed");
  }
  const { timeoutMs, maxResponseBytes } = resolveHttpLimits(limits);
  return (async (input: FetchInput, init: RequestInit = {}) => {
    const expectedUrl = requestUrl(input);
    if (!expectedUrl) throw new HttpFetchError("HTTP request input is malformed");
    let initSnapshot: RequestInit;
    let requestSignal: AbortSignal | undefined;
    try {
      if (!isRecord(init)) throw new HttpFetchError("HTTP request options are malformed");
      const rawSignal: unknown = init.signal;
      if (rawSignal !== undefined && rawSignal !== null) {
        if (typeof AbortSignal === "undefined" || !(rawSignal instanceof AbortSignal)) {
          throw new HttpFetchError("HTTP request options are malformed");
        }
        requestSignal = rawSignal;
      }
      if (
        !requestSignal &&
        typeof Request !== "undefined" &&
        input instanceof Request
      ) {
        requestSignal = input.signal;
      }
      initSnapshot = { ...init };
    } catch (error) {
      if (error instanceof HttpFetchError) throw error;
      throw new HttpFetchError("HTTP request options are malformed");
    }
    const controller = new AbortController();
    // No timer.unref() here. An unref'd timer lets the event loop empty
    // before the deadline on Node 20 and 22, cancelling the operation
    // instead of timing it out. The timer is cleared on settle below.
    const timer = setTimeout(() => controller.abort(new HttpTimeoutError(timeoutMs)), timeoutMs);
    try {
      let response: Response;
      try {
        const pending = (async () =>
          fetchFn(input, {
            ...initSnapshot,
            // Caller redirect preferences are overridden. Following a
            // redirect could forward payment or credential headers to
            // another origin, so every network path refuses redirects.
            redirect: "error",
            signal: combineSignals(requestSignal, controller.signal),
          }))();
        response = await raceWithTimeout(pending, controller.signal, timeoutMs);
      } catch (error) {
        if (controller.signal.aborted) throw new HttpTimeoutError(timeoutMs);
        if (requestSignal?.aborted) throw new HttpFetchError("HTTP request was aborted");
        if (looksLikeRedirectRefusal(error)) {
          throw new HttpRedirectError(
            "HTTP redirect refused; redirects are never followed",
          );
        }
        throw new HttpFetchError("HTTP request failed");
      }
      let status: number;
      let headers: Headers;
      let body: ReadableStream<Uint8Array> | null;
      let responseUrl: string;
      try {
        if (typeof Response === "undefined" || !(response instanceof Response)) {
          throw new HttpFetchError("HTTP fetch returned an invalid response");
        }
        status = response.status;
        headers = response.headers;
        body = response.body;
        responseUrl = response.url;
      } catch (error) {
        if (error instanceof HttpFetchError) throw error;
        throw new HttpFetchError("HTTP fetch returned an invalid response");
      }
      if (
        !Number.isSafeInteger(status) ||
        !(status === 101 || (status >= 200 && status <= 599)) ||
        typeof responseUrl !== "string" ||
        responseUrl.length > MAX_HTTP_REQUEST_URL_CHARS
      ) {
        await cancelQuietly(body);
        throw new HttpFetchError("HTTP fetch returned an invalid response");
      }
      if (REDIRECT_STATUSES.has(status)) {
        await cancelQuietly(body);
        throw new HttpRedirectError(
          `HTTP ${status} redirect refused; redirects are never followed`,
        );
      }
      if (responseUrl) {
        let finalUrl: URL | undefined;
        try {
          finalUrl = new URL(responseUrl);
          finalUrl.hash = "";
        } catch {
          finalUrl = undefined;
        }
        if (!finalUrl || finalUrl.href !== expectedUrl.href) {
          await cancelQuietly(body);
          throw new HttpRedirectError(
            "HTTP response came from a different URL than requested; redirect refused",
          );
        }
      }
      let bytes: Uint8Array<ArrayBuffer>;
      try {
        bytes = await raceWithTimeout(
          readBoundedBytes(headers, body, maxResponseBytes, controller.signal),
          controller.signal,
          timeoutMs,
        );
      } catch (error) {
        if (controller.signal.aborted) throw new HttpTimeoutError(timeoutMs);
        if (
          error instanceof ResponseTooLargeError ||
          error instanceof HttpFetchError
        ) {
          throw error;
        }
        throw new HttpFetchError("HTTP response body could not be read");
      }
      const nullBodyStatus =
        status === 101 || status === 204 || status === 205 || status === 304;
      try {
        return new Response(nullBodyStatus || bytes.byteLength === 0 ? null : bytes, {
          status,
          headers,
        });
      } catch {
        throw new HttpFetchError("HTTP fetch returned an invalid response");
      }
    } catch (error) {
      if (controller.signal.aborted && !(error instanceof HttpFetchError)) {
        throw new HttpTimeoutError(timeoutMs);
      }
      if (
        error instanceof HttpTimeoutError ||
        error instanceof ResponseTooLargeError ||
        error instanceof HttpRedirectError ||
        error instanceof HttpFetchError
      ) {
        throw error;
      }
      throw new HttpFetchError("HTTP request failed");
    } finally {
      clearTimeout(timer);
    }
  }) as typeof fetch;
}

export async function fetchTextBounded(
  fetchFn: typeof fetch,
  input: FetchInput,
  init: RequestInit = {},
  limits: HttpLimits = {},
): Promise<{ response: Response; text: string }> {
  const response = await boundedFetch(fetchFn, limits)(input, init);
  try {
    return { response, text: await response.text() };
  } catch {
    throw new HttpFetchError("HTTP response body could not be read");
  }
}

export async function fetchJsonBounded(
  fetchFn: typeof fetch,
  input: FetchInput,
  init: RequestInit = {},
  limits: HttpLimits = {},
): Promise<{ response: Response; json: unknown; text: string }> {
  const { response, text } = await fetchTextBounded(fetchFn, input, init, limits);
  let json: unknown;
  try {
    json = JSON.parse(text) as unknown;
  } catch {
    throw new Error(`Expected a JSON response, got invalid JSON (HTTP ${response.status})`);
  }
  return { response, json, text };
}
