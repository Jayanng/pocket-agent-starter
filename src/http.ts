export type FetchInput = string | URL | Request;

export interface HttpLimits {
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export const DEFAULT_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 1_048_576;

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

export function resolveHttpLimits(limits: HttpLimits = {}): Required<HttpLimits> {
  const timeoutMs = limits.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxResponseBytes = limits.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("timeoutMs must be a positive finite number");
  }
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes <= 0) {
    throw new Error("maxResponseBytes must be a positive safe integer");
  }
  return { timeoutMs, maxResponseBytes };
}

async function readBoundedBytes(
  response: Response,
  maxResponseBytes: number,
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
 */
export function boundedFetch(
  fetchFn: typeof fetch,
  limits: HttpLimits = {},
): typeof fetch {
  const { timeoutMs, maxResponseBytes } = resolveHttpLimits(limits);
  return (async (input: FetchInput, init: RequestInit = {}) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new HttpTimeoutError(timeoutMs)), timeoutMs);
    timer.unref?.();
    try {
      const requestSignal =
        init.signal ??
        (typeof Request !== "undefined" && input instanceof Request ? input.signal : undefined);
      const response = await raceWithTimeout(
        fetchFn(input, {
          ...init,
          signal: combineSignals(requestSignal, controller.signal),
        }),
        controller.signal,
        timeoutMs,
      );
      let bytes: Uint8Array<ArrayBuffer>;
      try {
        bytes = await raceWithTimeout(readBoundedBytes(response, maxResponseBytes), controller.signal, timeoutMs);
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
