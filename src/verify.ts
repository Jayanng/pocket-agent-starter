import type { VerificationItem, VerificationResult } from "./types.js";

export interface LiteratureWork {
  title: string;
  year: number;
  doi: string;
  cited_by?: number;
}

type FetchFn = typeof fetch;

function normalizeTitle(title: string): string {
  return title.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}

function normalizeDoi(doi: string): string {
  return doi.toLowerCase().replace(/^https?:\/\/doi\.org\//, "").trim();
}

/**
 * Cross-check literature works against OpenAlex, the free source index
 * behind the Academic Literature Search service. Title, year, and DOI
 * must match. Citation counts move over time, so they are reported for
 * context and never used as the pass rule.
 */
export async function verifyLiteratureWorks(
  works: LiteratureWork[],
  fetchFn: FetchFn = fetch,
): Promise<VerificationResult> {
  const items: VerificationItem[] = [];
  for (const work of works) {
    const url = `https://api.openalex.org/works/https://doi.org/${normalizeDoi(work.doi)}`;
    const response = await fetchFn(url, { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(`OpenAlex lookup failed with HTTP ${response.status} for ${work.doi}`);
    const live = (await response.json()) as {
      display_name?: string;
      publication_year?: number;
      doi?: string;
      cited_by_count?: number;
    };
    items.push({
      doi: work.doi,
      titleMatches: normalizeTitle(live.display_name ?? "") === normalizeTitle(work.title),
      yearMatches: live.publication_year === work.year,
      doiMatches: normalizeDoi(live.doi ?? "") === normalizeDoi(work.doi),
      liveTitle: live.display_name ?? "",
      liveYear: live.publication_year ?? null,
      capturedCitedBy: work.cited_by,
      liveCitedBy: live.cited_by_count,
    });
  }
  const pass = items.every((item) => item.titleMatches && item.yearMatches && item.doiMatches);
  return {
    status: pass ? "PASS" : "FAIL",
    source: "https://api.openalex.org",
    items,
    note: "Title, year, and DOI checked live against OpenAlex. Citation counts move and are not the pass rule.",
  };
}
