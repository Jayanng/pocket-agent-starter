import { fetchJsonBounded, type HttpLimits } from "./http.js";
import type { VerificationItem, VerificationResult } from "./types.js";

export interface LiteratureWork {
  title: string;
  year: number;
  doi: string;
  cited_by?: number;
}

export interface VerifyOptions extends HttpLimits {
  fetchFn?: typeof fetch;
}

/** Hard cap on works accepted in one verification call. */
export const MAX_LITERATURE_WORKS_PER_CALL = 50;
/** Maximum simultaneous OpenAlex lookups during verification. */
export const OPENALEX_CONCURRENCY = 4;
/** String bounds for supplied and live literature fields. */
export const MAX_LITERATURE_TITLE_CHARS = 4_096;
export const MAX_LITERATURE_DOI_CHARS = 512;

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

function normalizeTitle(title: string): string {
  return title
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim();
}

export function normalizeDoi(doi: string): string {
  // Total: a non-string or revoked-proxy argument normalizes to
  // empty instead of throwing a raw TypeError.
  if (typeof doi !== "string") return "";
  return doi.toLowerCase().replace(/^https?:\/\/doi\.org\//, "").trim();
}

const DOI_PATTERN = /^10\.\d{4,9}\/[^\s]+$/;

interface WorkSnapshot {
  work: LiteratureWork | null;
  doiForItem: string;
  capturedCitedBy: number | undefined;
}

/**
 * Snapshot one supplied work by reading each field exactly once into
 * plain locals. A throwing or flipping getter can therefore never
 * make the lookup use one title, year, DOI, or citation count while
 * the returned item reports another. The failed-item fields come
 * from this same snapshot; the raw work is never re-read.
 */
function snapshotWork(rawWork: unknown): WorkSnapshot {
  let title: unknown;
  let year: unknown;
  let rawDoi: unknown;
  let citedBy: unknown;
  let readable = isRecord(rawWork);
  if (readable) {
    const record = rawWork as Record<string, unknown>;
    try {
      title = record.title;
    } catch {
      readable = false;
    }
    try {
      year = record.year;
    } catch {
      readable = false;
    }
    try {
      rawDoi = record.doi;
    } catch {
      readable = false;
    }
    try {
      citedBy = record.cited_by;
    } catch {
      readable = false;
    }
  }
  const doiForItem =
    typeof rawDoi === "string" && rawDoi.length <= MAX_LITERATURE_DOI_CHARS
      ? rawDoi
      : "";
  const capturedCitedBy =
    typeof citedBy === "number" &&
    Number.isSafeInteger(citedBy) &&
    citedBy >= 0
      ? citedBy
      : undefined;
  if (!readable) return { work: null, doiForItem, capturedCitedBy };
  if (
    typeof title !== "string" ||
    title.trim().length === 0 ||
    title.length > MAX_LITERATURE_TITLE_CHARS
  ) {
    return { work: null, doiForItem, capturedCitedBy };
  }
  if (typeof year !== "number" || !Number.isInteger(year)) {
    return { work: null, doiForItem, capturedCitedBy };
  }
  if (year < 1000 || year > 9999) return { work: null, doiForItem, capturedCitedBy };
  if (typeof rawDoi !== "string" || rawDoi.length > MAX_LITERATURE_DOI_CHARS) {
    return { work: null, doiForItem, capturedCitedBy };
  }
  const doi = normalizeDoi(rawDoi);
  if (!DOI_PATTERN.test(doi) || /[\u0000-\u001f\u007f]/.test(doi)) {
    return { work: null, doiForItem, capturedCitedBy };
  }
  if (citedBy !== undefined && capturedCitedBy === undefined) {
    return { work: null, doiForItem, capturedCitedBy };
  }
  return {
    work: {
      title,
      year,
      doi: rawDoi,
      ...(capturedCitedBy !== undefined ? { cited_by: capturedCitedBy } : {}),
    },
    doiForItem,
    capturedCitedBy,
  };
}

function failedItem(snapshot: WorkSnapshot): VerificationItem {
  return {
    doi: snapshot.doiForItem,
    titleMatches: false,
    yearMatches: false,
    doiMatches: false,
    liveTitle: "",
    liveYear: null,
    ...(snapshot.capturedCitedBy !== undefined
      ? { capturedCitedBy: snapshot.capturedCitedBy }
      : {}),
  };
}

interface VerifyOptionsSnapshot {
  fetchFn: typeof fetch;
  limits: HttpLimits;
  usable: boolean;
}

/**
 * Snapshot verify options exactly once. A throwing getter, a
 * non-function fetchFn, or non-numeric limits make verification fail
 * closed instead of throwing or silently using a different fetch.
 */
function snapshotVerifyOptions(
  options: VerifyOptions | typeof fetch,
): VerifyOptionsSnapshot {
  if (typeof options === "function") {
    return { fetchFn: options, limits: {}, usable: true };
  }
  if (!isRecord(options)) return { fetchFn: fetch, limits: {}, usable: false };
  let fetchFn: unknown;
  let timeoutMs: unknown;
  let maxResponseBytes: unknown;
  try {
    fetchFn = options.fetchFn;
  } catch {
    return { fetchFn: fetch, limits: {}, usable: false };
  }
  try {
    timeoutMs = options.timeoutMs;
  } catch {
    return { fetchFn: fetch, limits: {}, usable: false };
  }
  try {
    maxResponseBytes = options.maxResponseBytes;
  } catch {
    return { fetchFn: fetch, limits: {}, usable: false };
  }
  if (fetchFn !== undefined && typeof fetchFn !== "function") {
    return { fetchFn: fetch, limits: {}, usable: false };
  }
  if (
    (timeoutMs !== undefined && typeof timeoutMs !== "number") ||
    (maxResponseBytes !== undefined && typeof maxResponseBytes !== "number")
  ) {
    return { fetchFn: fetch, limits: {}, usable: false };
  }
  return {
    fetchFn: (fetchFn as typeof fetch | undefined) ?? fetch,
    limits: {
      ...(timeoutMs !== undefined ? { timeoutMs: timeoutMs as number } : {}),
      ...(maxResponseBytes !== undefined
        ? { maxResponseBytes: maxResponseBytes as number }
        : {}),
    },
    usable: true,
  };
}

/**
 * Cross-check literature works against OpenAlex, the free source index
 * behind the Academic Literature Search service. Exactly three fields
 * are verified: title, year, and DOI. Nothing else is claimed.
 * Citation counts move over time, so they are reported for context and
 * never used as the pass rule. Empty input fails. More than
 * MAX_LITERATURE_WORKS_PER_CALL works fails closed with no lookups, and
 * OpenAlex lookups run with at most OPENALEX_CONCURRENCY in flight, so
 * a large supplier result cannot fan out into unbounded requests.
 * The works array, each work, the options, and each live response
 * field are snapshotted by reading them exactly once into plain
 * locals. Revoked proxies for the works array, a work, or the
 * options, sparse entries, throwing getters, oversized titles or
 * DOIs, malformed works, OpenAlex errors, timeouts, oversized
 * responses, garbage fetch results, and a negative, fractional, or
 * otherwise malformed live cited_by_count all fail closed with a
 * FAIL result or FAIL item instead of throwing past the caller. A
 * malformed live citation count is never reported as liveCitedBy.
 */
export async function verifyLiteratureWorks(
  works: LiteratureWork[],
  options: VerifyOptions | typeof fetch = {},
): Promise<VerificationResult> {
  const note =
    "Exactly title, year, and DOI checked live against OpenAlex. Citation counts move and are not the pass rule.";
  const failResult = (prefix: string): VerificationResult => ({
    status: "FAIL",
    source: "https://api.openalex.org",
    items: [],
    note: `${prefix} ${note}`,
  });

  const optionsSnapshot = snapshotVerifyOptions(options);
  if (!optionsSnapshot.usable) {
    return failResult("Verification options were malformed, so nothing was verified.");
  }
  const { fetchFn, limits } = optionsSnapshot;

  let workCount = 0;
  let isArray = false;
  try {
    isArray = Array.isArray(works);
    if (isArray) workCount = works.length;
  } catch {
    isArray = false;
    workCount = 0;
  }
  if (!isArray || !Number.isSafeInteger(workCount) || workCount === 0) {
    return failResult("No works supplied, so nothing was verified.");
  }
  if (workCount > MAX_LITERATURE_WORKS_PER_CALL) {
    return failResult(
      `Too many works supplied: ${workCount} exceeds the per-call cap of ${MAX_LITERATURE_WORKS_PER_CALL}, so nothing was verified.`,
    );
  }

  // Snapshot every index exactly once before any lookup starts, so a
  // flipping index getter cannot swap a work after it was checked.
  // Sparse holes and throwing index getters become malformed works.
  const snapshots: WorkSnapshot[] = new Array<WorkSnapshot>(workCount);
  for (let index = 0; index < workCount; index += 1) {
    let rawWork: unknown;
    let present = false;
    try {
      present = Object.prototype.hasOwnProperty.call(works, index);
      if (present) rawWork = works[index];
    } catch {
      present = false;
      rawWork = undefined;
    }
    snapshots[index] = present
      ? snapshotWork(rawWork)
      : { work: null, doiForItem: "", capturedCitedBy: undefined };
  }

  const verifyOne = async (snapshot: WorkSnapshot): Promise<VerificationItem> => {
    const work = snapshot.work;
    if (!work) return failedItem(snapshot);
    const doi = normalizeDoi(work.doi);
    const encodedDoi = doi.split("/").map(encodeURIComponent).join("/");
    const url = `https://api.openalex.org/works/https://doi.org/${encodedDoi}`;
    try {
      const result: unknown = await fetchJsonBounded(
        fetchFn,
        url,
        { headers: { Accept: "application/json" } },
        limits,
      );
      if (!isRecord(result)) return failedItem(snapshot);
      const response: unknown = result.response;
      const json: unknown = result.json;
      if (!isRecord(response) && typeof response !== "object") {
        return failedItem(snapshot);
      }
      let responseOk: unknown;
      try {
        responseOk = (response as { ok?: unknown } | null)?.ok;
      } catch {
        return failedItem(snapshot);
      }
      if (responseOk !== true || !isRecord(json)) return failedItem(snapshot);

      // Read each live field exactly once into a plain local.
      let displayName: unknown;
      let publicationYear: unknown;
      let liveDoiValue: unknown;
      let citedByCount: unknown;
      try {
        displayName = json.display_name;
      } catch {
        return failedItem(snapshot);
      }
      try {
        publicationYear = json.publication_year;
      } catch {
        return failedItem(snapshot);
      }
      try {
        liveDoiValue = json.doi;
      } catch {
        return failedItem(snapshot);
      }
      try {
        citedByCount = json.cited_by_count;
      } catch {
        return failedItem(snapshot);
      }

      if (
        citedByCount !== undefined &&
        (typeof citedByCount !== "number" ||
          !Number.isSafeInteger(citedByCount) ||
          citedByCount < 0)
      ) {
        return failedItem(snapshot);
      }
      const liveTitle = typeof displayName === "string" ? displayName : "";
      if (liveTitle.length > MAX_LITERATURE_TITLE_CHARS) return failedItem(snapshot);
      const liveYear =
        typeof publicationYear === "number" &&
        Number.isInteger(publicationYear) &&
        publicationYear >= 1000 &&
        publicationYear <= 9999
          ? publicationYear
          : null;
      const liveDoi = typeof liveDoiValue === "string" ? liveDoiValue : "";
      if (liveDoi.length > MAX_LITERATURE_DOI_CHARS) return failedItem(snapshot);
      const normalizedLiveTitle = normalizeTitle(liveTitle);
      const normalizedWorkTitle = normalizeTitle(work.title);
      return {
        doi: work.doi,
        // Both normalized titles must be non-empty, so punctuation-only
        // titles cannot false-pass by both normalizing to empty.
        titleMatches:
          normalizedLiveTitle.length > 0 &&
          normalizedWorkTitle.length > 0 &&
          normalizedLiveTitle === normalizedWorkTitle,
        yearMatches: liveYear === work.year,
        doiMatches: liveDoi.length > 0 && normalizeDoi(liveDoi) === doi,
        liveTitle,
        liveYear,
        ...(work.cited_by !== undefined ? { capturedCitedBy: work.cited_by } : {}),
        ...(typeof citedByCount === "number" ? { liveCitedBy: citedByCount } : {}),
      };
    } catch {
      return failedItem(snapshot);
    }
  };

  const items: VerificationItem[] = new Array<VerificationItem>(workCount);
  let nextIndex = 0;
  const workers = Array.from(
    { length: Math.min(OPENALEX_CONCURRENCY, workCount) },
    async () => {
      for (;;) {
        const index = nextIndex;
        nextIndex += 1;
        if (index >= workCount) return;
        const snapshot = snapshots[index] as WorkSnapshot;
        try {
          items[index] = await verifyOne(snapshot);
        } catch {
          items[index] = failedItem(snapshot);
        }
      }
    },
  );
  await Promise.all(workers);
  const pass =
    items.length > 0 &&
    items.every((item) => item.titleMatches && item.yearMatches && item.doiMatches);
  return {
    status: pass ? "PASS" : "FAIL",
    source: "https://api.openalex.org",
    items,
    note,
  };
}
