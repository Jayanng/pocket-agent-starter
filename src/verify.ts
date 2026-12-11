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
  try {
    if (!isRecord(work)) return null;
    const title = work.title;
    const year = work.year;
    const rawDoi = work.doi;
    const citedBy = work.cited_by;
    if (typeof title !== "string" || title.trim().length === 0) return null;
    if (typeof year !== "number" || !Number.isInteger(year)) return null;
    if (year < 1000 || year > 9999) return null;
    if (typeof rawDoi !== "string") return null;
    const doi = normalizeDoi(rawDoi);
    if (!DOI_PATTERN.test(doi) || /[\u0000-\u001f\u007f]/.test(doi)) return null;
    if (
      citedBy !== undefined &&
      (typeof citedBy !== "number" || !Number.isInteger(citedBy) || citedBy < 0)
    ) {
      return null;
    }
    return {
      title,
      year,
      doi: rawDoi,
      ...(typeof citedBy === "number" ? { cited_by: citedBy } : {}),
    };
  } catch {
    // A throwing getter or other hostile runtime object is a malformed
    // work. It fails closed as a FAIL item, never as a throw.
    return null;
  }
}

function failedItem(work: unknown): VerificationItem {
  let doi = "";
  let capturedCitedBy: number | undefined;
  try {
    const candidate = (work as LiteratureWork | null | undefined)?.doi;
    if (typeof candidate === "string") doi = candidate;
  } catch {
    doi = "";
  }
  try {
    const candidate = (work as LiteratureWork | null | undefined)?.cited_by;
    if (typeof candidate === "number") capturedCitedBy = candidate;
  } catch {
    capturedCitedBy = undefined;
  }
  return {
    doi,
    titleMatches: false,
    yearMatches: false,
    doiMatches: false,
    liveTitle: "",
    liveYear: null,
    ...(capturedCitedBy !== undefined ? { capturedCitedBy } : {}),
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

  let workCount = 0;
  try {
    workCount = Array.isArray(works) ? works.length : 0;
  } catch {
    workCount = 0;
  }
  if (!Array.isArray(works) || workCount === 0) {
    return {
      status: "FAIL",
      source: "https://api.openalex.org",
      items: [],
      note: `No works supplied, so nothing was verified. ${note}`,
    };
  }

  if (workCount > MAX_LITERATURE_WORKS_PER_CALL) {
    return {
      status: "FAIL",
      source: "https://api.openalex.org",
      items: [],
      note: `Too many works supplied: ${workCount} exceeds the per-call cap of ${MAX_LITERATURE_WORKS_PER_CALL}, so nothing was verified. ${note}`,
    };
  }

  const verifyOne = async (rawWork: unknown): Promise<VerificationItem> => {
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

  const items: VerificationItem[] = new Array<VerificationItem>(workCount);
  let nextIndex = 0;
  const workers = Array.from(
    { length: Math.min(OPENALEX_CONCURRENCY, workCount) },
    async () => {
      for (;;) {
        const index = nextIndex;
        nextIndex += 1;
        if (index >= workCount) return;
        let rawWork: unknown;
        try {
          // Sparse arrays and throwing index getters land here. Both
          // are malformed works and fail closed as FAIL items.
          rawWork = works[index];
        } catch {
          items[index] = failedItem(undefined);
          continue;
        }
        try {
          items[index] = await verifyOne(rawWork as LiteratureWork);
        } catch {
          items[index] = failedItem(rawWork);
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
