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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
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
  return doi.toLowerCase().replace(/^https?:\/\/doi\.org\//, "").trim();
}

const DOI_PATTERN = /^10\.\d{4,9}\/[^\s]+$/;

function validateWork(work: unknown): LiteratureWork | null {
  if (!isRecord(work)) return null;
  if (typeof work.title !== "string" || work.title.trim().length === 0) return null;
  if (typeof work.year !== "number" || !Number.isInteger(work.year)) return null;
  if (work.year < 1000 || work.year > 9999) return null;
  if (typeof work.doi !== "string") return null;
  const doi = normalizeDoi(work.doi);
  if (!DOI_PATTERN.test(doi) || /[\u0000-\u001f\u007f]/.test(doi)) return null;
  if (work.cited_by !== undefined && (typeof work.cited_by !== "number" || !Number.isInteger(work.cited_by) || work.cited_by < 0)) {
    return null;
  }
  return {
    title: work.title,
    year: work.year,
    doi: work.doi,
    ...(typeof work.cited_by === "number" ? { cited_by: work.cited_by } : {}),
  };
}

function failedItem(work: LiteratureWork): VerificationItem {
  return {
    doi: typeof work?.doi === "string" ? work.doi : "",
    titleMatches: false,
    yearMatches: false,
    doiMatches: false,
    liveTitle: "",
    liveYear: null,
    ...(typeof work?.cited_by === "number" ? { capturedCitedBy: work.cited_by } : {}),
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
 * Malformed works, OpenAlex errors, timeouts, and oversized responses
 * all fail closed with a FAIL result instead of throwing past the caller.
 */
export async function verifyLiteratureWorks(
  works: LiteratureWork[],
  options: VerifyOptions | typeof fetch = {},
): Promise<VerificationResult> {
  const fetchFn = typeof options === "function" ? options : (options.fetchFn ?? fetch);
  const limits: HttpLimits = typeof options === "function" ? {} : options;
  const note =
    "Exactly title, year, and DOI checked live against OpenAlex. Citation counts move and are not the pass rule.";

  if (!Array.isArray(works) || works.length === 0) {
    return {
      status: "FAIL",
      source: "https://api.openalex.org",
      items: [],
      note: `No works supplied, so nothing was verified. ${note}`,
    };
  }

  if (works.length > MAX_LITERATURE_WORKS_PER_CALL) {
    return {
      status: "FAIL",
      source: "https://api.openalex.org",
      items: [],
      note: `Too many works supplied: ${works.length} exceeds the per-call cap of ${MAX_LITERATURE_WORKS_PER_CALL}, so nothing was verified. ${note}`,
    };
  }

  const verifyOne = async (rawWork: LiteratureWork): Promise<VerificationItem> => {
    const work = validateWork(rawWork);
    if (!work) return failedItem(rawWork);
    const doi = normalizeDoi(work.doi);
    const encodedDoi = doi.split("/").map(encodeURIComponent).join("/");
    const url = `https://api.openalex.org/works/https://doi.org/${encodedDoi}`;
    try {
      const { response, json } = await fetchJsonBounded(
        fetchFn,
        url,
        { headers: { Accept: "application/json" } },
        limits,
      );
      if (!response.ok || !isRecord(json)) return failedItem(work);
      const liveTitle = typeof json.display_name === "string" ? json.display_name : "";
      const liveYear =
        typeof json.publication_year === "number" && Number.isInteger(json.publication_year)
          ? json.publication_year
          : null;
      const liveDoi = typeof json.doi === "string" ? json.doi : "";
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
        ...(typeof json.cited_by_count === "number" ? { liveCitedBy: json.cited_by_count } : {}),
      };
    } catch {
      return failedItem(work);
    }
  };

  const items: VerificationItem[] = new Array<VerificationItem>(works.length);
  let nextIndex = 0;
  const workers = Array.from(
    { length: Math.min(OPENALEX_CONCURRENCY, works.length) },
    async () => {
      for (;;) {
        const index = nextIndex;
        nextIndex += 1;
        if (index >= works.length) return;
        items[index] = await verifyOne(works[index] as LiteratureWork);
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
