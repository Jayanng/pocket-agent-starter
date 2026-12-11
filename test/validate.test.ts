import assert from "node:assert/strict";
import test from "node:test";
import { capturedLiteratureResponse, injectedWebSearchResponse } from "../src/fixtures.js";
import { validateEnvelope } from "../src/validate.js";

test("clean captured literature response passes", () => {
  const result = validateEnvelope(capturedLiteratureResponse, {
    expectedServiceId: "literature-search",
    requiredDataFields: ["works"],
  });
  assert.equal(result.status, "PASS");
  assert.equal(result.findings.length, 0);
});

test("injected test fixture is blocked and quarantined", () => {
  const result = validateEnvelope(injectedWebSearchResponse, {
    expectedServiceId: "agentsearch-web-search-v1",
    requiredDataFields: ["results"],
  });
  assert.equal(result.status, "BLOCK");
  assert.ok(result.quarantinedPaths.some((path) => path.includes("snippet")));
  assert.ok(result.findings.some((finding) => finding.rule === "override-instructions"));
});

test("schema failures block", () => {
  assert.equal(validateEnvelope(null).status, "BLOCK");
  assert.equal(validateEnvelope({ portal: { serviceId: "x" } }).status, "BLOCK");
  const wrongService = validateEnvelope(capturedLiteratureResponse, {
    expectedServiceId: "agentsearch-web-search-v1",
  });
  assert.equal(wrongService.status, "BLOCK");
  assert.equal(wrongService.schemaOk, false);
});
