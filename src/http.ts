export type FetchInput = string | URL | Request;

export interface HttpLimits {
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export const DEFAULT_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 1_048_576;
/** Largest delay setTimeout accepts without overflowing to 1 ms. */
export const MAX_TIMEOUT_MS = 2_147_483_647;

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

const REDIRECT_STATUSES = new Set([300, 301, 302, 303, 305, 307, 308]);

function requestUrl(input: FetchInput): URL | undefined {
  try {
    const raw =
      typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const url = new URL(raw);
    url.hash = "";
    return url;
  } catch {
    return undefined;
  }
}

export function resolveHttpLimits(limits: HttpLimits = {}): Required<HttpLimits> {
  const timeoutMs = limits.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxResponseBytes = limits.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("timeoutMs must be a positive finite number");
  }
  if (timeoutMs > MAX_TIMEOUT_MS) {
    throw new Error(
      `timeoutMs must not exceed ${MAX_TIMEOUT_MS} ms; larger values overflow the platform timer`,
    );
  }
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes <= 0) {
    throw new Error("maxResponseBytes must be a positive safe integer");
  }
  return { timeoutMs, maxResponseBytes };
}

async function readBoundedBytes(
  response: Response,
  maxResponseBytes: number,
  signal?: AbortSignal,
): Promise<Uint8Array<ArrayBuffer>> {
  const declared = response.headers.get("content-length");
  if (declared !== null) {
    const length = Number(declared);
    if (Number.isFinite(length) && length > maxResponseBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new ResponseTooLargeError(maxResponseBytes);
    }
  }
  if (!response.body) return new Uint8Array(new ArrayBuffer(0));
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  // If the deadline fires while a read is stalled, cancel the reader
  // so the underlying stream is released even when the fetch
  // implementation ignores the abort signal. The timeout race in the
  // caller rejects first; this finally path does the cleanup.
  const cancelOnAbort = () => {
    void reader.cancel().catch(() => undefined);
  };
  if (signal) {
    if (signal.aborted) cancelOnAbort();
    else signal.addEventListener("abort", cancelOnAbort, { once: true });
  }
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxResponseBytes) {
        await reader.cancel().catch(() => undefined);
        throw new ResponseTooLargeError(maxResponseBytes);
      }
      chunks.push(value);
    }
  } finally {
    if (signal) signal.removeEventListener("abort", cancelOnAbort);
    if (signal?.aborted) {
      await reader.cancel().catch(() => undefined);
    }
    reader.releaseLock();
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
  callerSignal: AbortSignal | null | undefined,
  timeoutSignal: AbortSignal,
): AbortSignal {
  if (!callerSignal) return timeoutSignal;
  return AbortSignal.any([callerSignal, timeoutSignal]);
}

async function raceWithTimeout<T>(promise: Promise<T>, signal: AbortSignal, timeoutMs: number): Promise<T> {
  if (signal.aborted) throw signal.reason instanceof Error ? signal.reason : new HttpTimeoutError(timeoutMs);
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_resolve, reject) => {
    onAbort = () => reject(signal.reason instanceof Error ? signal.reason : new HttpTimeoutError(timeoutMs));
    signal.addEventListener("abort", onAbort, { once: true });
  });
  try {
    return await Promise.race([promise, aborted]);
  } finally {
    if (onAbort) signal.removeEventListener("abort", onAbort);
  }
}

/**
 * Wrap fetch with a deadline covering both the request and the full
 * response-body read, plus a hard response-size cap. The returned
 * Response is rebuilt from the bounded bytes so callers cannot bypass
 * the cap by streaming an unbounded body afterwards.
 *
 * Redirects are refused, never followed. This matters most for the
 * paid retry: a 307 or 308 would otherwise forward the
 * payment-signature header, a bearer payment authorization, to
 * whatever origin the redirect names. The timeout timer is
 * deliberately not unref'd: while a request is pending it must keep
 * the event loop alive so the deadline actually fires on Node 20 and
 * 22, instead of the process or test runner exiting first.
 */
export function boundedFetch(
  fetchFn: typeof fetch,
  limits: HttpLimits = {},
): typeof fetch {
  const { timeoutMs, maxResponseBytes } = resolveHttpLimits(limits);
  return (async (input: FetchInput, init: RequestInit = {}) => {
    const controller = new AbortController();
    // No timer.unref() here. An unref'd timer lets the event loop empty
    // before the deadline on Node 20 and 22, cancelling the operation
    // instead of timing it out. The timer is cleared on settle below.
    const timer = setTimeout(() => controller.abort(new HttpTimeoutError(timeoutMs)), timeoutMs);
    try {
      const requestSignal =
        init.signal ??
        (typeof Request !== "undefined" && input instanceof Request ? input.signal : undefined);
      let response: Response;
      try {
        response = await raceWithTimeout(
          fetchFn(input, {
            ...init,
            // Caller redirect preferences are overridden. Following a
            // redirect could forward payment or credential headers to
            // another origin, so every network path refuses redirects.
            redirect: "error",
            signal: combineSignals(requestSignal, controller.signal),
          }),
          controller.signal,
          timeoutMs,
        );
      } catch (error) {
        const cause = error instanceof Error ? error.cause : undefined;
        const detail = `${error instanceof Error ? error.message : String(error)} ${
          cause instanceof Error ? cause.message : ""
        }`;
        if (/unexpected redirect/i.test(detail)) {
          throw new HttpRedirectError(
            "HTTP redirect refused; redirects are never followed",
          );
        }
        throw error;
      }
      if (REDIRECT_STATUSES.has(response.status)) {
        await response.body?.cancel().catch(() => undefined);
        throw new HttpRedirectError(
          `HTTP ${response.status} redirect refused; redirects are never followed`,
        );
      }
      const expectedUrl = requestUrl(input);
      if (expectedUrl && response.url) {
        let finalUrl: URL | undefined;
        try {
          finalUrl = new URL(response.url);
          finalUrl.hash = "";
        } catch {
          finalUrl = undefined;
        }
        if (!finalUrl || finalUrl.href !== expectedUrl.href) {
          await response.body?.cancel().catch(() => undefined);
          throw new HttpRedirectError(
            "HTTP response came from a different URL than requested; redirect refused",
          );
        }
      }
      let bytes: Uint8Array<ArrayBuffer>;
      try {
        bytes = await raceWithTimeout(readBoundedBytes(response, maxResponseBytes, controller.signal), controller.signal, timeoutMs);
      } catch (error) {
        if (controller.signal.aborted && controller.signal.reason instanceof HttpTimeoutError) {
          throw controller.signal.reason;
        }
        throw error;
      }
      const nullBodyStatus = response.status === 204 || response.status === 205 || response.status === 304;
      return new Response(nullBodyStatus || bytes.byteLength === 0 ? null : bytes, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
      });
    } catch (error) {
      if (controller.signal.aborted && controller.signal.reason instanceof HttpTimeoutError) {
        throw controller.signal.reason;
      }
      throw error;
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
  return { response, text: await response.text() };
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
