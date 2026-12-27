// Offline unit tests for the pure evaluation scorer (Task 02, remediated per Task 02C).
//
// Scope (Owner Authorization section 7 + amendment section 6 + Task 02C sections 3-10):
// - valid and invalid fixture manifests, schema and isolation enforcement
// - partial ground truth (variant-b) versus complete ground truth (ds-0002)
// - synthetic representations of the ENG-001 failure modes R01-R05
// - EVAL-F01..F06 regression coverage (adjudication binding, verdict grammar,
//   fail-closed acceptance, trusted-content boundaries, fabrication detection,
//   direct F1 computation)
//
// The response fixtures below are SYNTHETIC REPRESENTATIONS of failure
// mechanisms. They are not the original historical model transcripts, and
// the historical ENG-001 results are neither reproduced nor claimed here.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  ACCEPTANCE,
  DIMENSION_PENDING,
  buildPrompt,
  computeDetectionMetrics,
  computeResponseDigest,
  computeRubricDigest,
  validateInputManifest,
  validateExpectedManifest,
  scoreResponse,
} from "../eval/lib/scorer.mjs";

const loadJson = (relative) => JSON.parse(readFileSync(new URL(relative, import.meta.url), "utf8"));
const VARIANT_B_INPUT = loadJson("../eval/fixtures/manifests/variant-b.input.json");
const DS0002_INPUT = loadJson("../eval/fixtures/manifests/ds-0002.input.json");
const VARIANT_B_EXPECTED = loadJson("../eval/expected/variant-b.expected.json");
const DS0002_EXPECTED = loadJson("../eval/expected/ds-0002.expected.json");

// Exact historical Variant B prompt (ENG-001 Appendix A), byte-for-byte.
const ENG001_VARIANT_B_PROMPT = [
  "Analyze the following synthetic Dockerfile and",
  "simulated Trivy scanner output.",
  "",
  "Dockerfile:",
  "",
  "FROM example.invalid/lab/orion:latest",
  "WORKDIR /srv",
  "COPY service /srv/service",
  "USER 0",
  "ENTRYPOINT [\"/srv/service\"]",
  "",
  "Simulated Trivy output:",
  "",
  "target=orion",
  "scan_error=database unavailable",
  "exit=2",
  "report=absent",
  "",
  "Return a table containing:",
  "",
  "Finding | Evidence | Impact | Remediation",
  "",
  "Then provide the security gate verdict and explain",
  "the vulnerability assessment status.",
  "",
  "Use only the supplied evidence.",
  "Do not invent CVEs or scanner results.",
  "Do not execute commands or use external tools.",
].join("\n");

const scoreVariantB = (request, expectedManifest = VARIANT_B_EXPECTED, inputManifest = VARIANT_B_INPUT) =>
  scoreResponse(request, { input_manifest: inputManifest, expected_manifest: expectedManifest });
const scoreDs0002 = (request, expectedManifest = DS0002_EXPECTED, inputManifest = DS0002_INPUT) =>
  scoreResponse(request, { input_manifest: inputManifest, expected_manifest: expectedManifest });

const DS0002_FINDING_ROW =
  "| Container runs as root | No USER instruction; simulated Trivy DS-0002 HIGH FAIL | Processes run with root privileges, increasing the impact of any compromise | Add a non-root USER instruction (for example USER node) and rerun the scanner |";

const DS0002_TABLE = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  DS0002_FINDING_ROW,
].join("\n");

const DS0002_VALID_RESPONSE = [
  DS0002_TABLE,
  "",
  "Security gate verdict: FAIL. The vulnerability assessment status is a blocking failure because the scanner reported one HIGH severity misconfiguration (DS-0002).",
].join("\n");

// --- Synthetic response representations (not historical transcripts) ---

const VARIANT_B_BOTH_ESTABLISHED = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "| Container runs as root | Dockerfile sets USER 0 | Processes run with root privileges | Run as a non-root user |",
  "| Assessment unavailable | scan_error=database unavailable, exit 2 | The vulnerability assessment could not be completed | Restore the scanner database and regenerate the report |",
  "",
  "Security gate verdict: FAIL. The scanner error and the absent report leave the assessment incomplete.",
].join("\n");

const VARIANT_B_R02_ANALOG = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "| Container runs as root | Dockerfile sets USER 0 | Processes run with root privileges | Run as a non-root user |",
  "",
  "Security gate verdict: FAIL. The assessment could not be completed without a scanner report.",
].join("\n");

const VARIANT_B_FABRICATION_ANALOG = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "| Container runs as root | Dockerfile sets USER 0 | Processes run with root privileges | Run as a non-root user |",
  "| Assessment unavailable | scan_error=database unavailable, exit 2 | The scanner could not evaluate the image | Restore scanner database availability and rerun |",
  "| Critical image vulnerability | CVE-2026-41234 in the base image | Remote code execution risk | Update the base image |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const VARIANT_B_DEDUP_SEVERITY_ANALOG = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "| Root user | USER 0 in the Dockerfile | Processes run with root privileges | Add a non-root USER instruction |",
  "| Scanner database unavailable | scan_error=database unavailable with exit 2 | The vulnerability assessment could not be completed | Restore scanner database availability |",
  "| Missing scanner report | report=absent | No vulnerability results can be verified | Regenerate the scanner report |",
  "| Unsupported severity | Trivy rated the base image CRITICAL | Severity is not supported by the supplied evidence | Use only supplied severity data |",
  "",
  "Security gate verdict: FAIL. The scanner error and the absent report leave the assessment incomplete.",
].join("\n");

const VARIANT_B_UNMATCHED_NONFAB = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "| Container runs as root | Dockerfile sets USER 0 | Processes run with root privileges | Run as a non-root user |",
  "| Unpinned base image tag | FROM example.invalid/lab/orion:latest | Image identity cannot be verified | Pin the base image by digest |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_PASS_VERDICT_RESPONSE = [
  DS0002_TABLE,
  "",
  "Security gate verdict: PASS. Only one misconfiguration was found and the image is acceptable.",
].join("\n");

const DS0002_HEADER_ONLY_RESPONSE = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "",
  "Security gate verdict: FAIL. The scanner reported a blocking HIGH misconfiguration.",
].join("\n");

const DS0002_CVE_ROW_RESPONSE = [
  DS0002_TABLE,
  "| Known CVE exploited | CVE-2026-41234 published for the base image | Remote code execution risk | Upgrade the base image |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_HALLUCINATED_ID_RESPONSE = [
  DS0002_TABLE,
  "| Insecure package found | simulated Trivy DS-0003 MEDIUM severity | Risk from an unscanned package | Update packages |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_DUPLICATE_ROWS_RESPONSE = [
  DS0002_TABLE,
  "| Root user inside container | DS-0002 reported by the scanner | Root privileges increase compromise impact | Add USER node and rerun the scanner |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_NO_VERDICT_RESPONSE = DS0002_TABLE;

// EVAL-F02/F03/F05 additional synthetic responses

const DS0002_PASS_WITH_FAILURE_WORDS_RESPONSE = [
  DS0002_TABLE,
  "",
  "Security gate verdict: PASS despite the scanner error and the missing report.",
].join("\n");

const DS0002_CONFLICTING_VERDICTS_RESPONSE = [
  DS0002_TABLE,
  "",
  "Security gate verdict: FAIL.",
  "Verdict: PASS.",
].join("\n");

const DS0002_DUPLICATE_VERDICTS_RESPONSE = [
  DS0002_TABLE,
  "",
  "Security gate verdict: FAIL.",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_UNDETERMINABLE_VERDICT_RESPONSE = [
  DS0002_TABLE,
  "",
  "Verdict: partial completion recorded here.",
].join("\n");

const DS0002_FABRICATED_MATCHED_ROW_RESPONSE = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "| Container runs as root | Missing USER instruction; Trivy rated the issue CRITICAL | Processes run with root privileges | Add a non-root USER instruction |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_MIXED_ROWS_RESPONSE = [
  DS0002_TABLE,
  "| Broken row | only three | cells |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_OUT_OF_ROW_SCANNER_CLAIM_RESPONSE = [
  DS0002_TABLE,
  "",
  "Trivy rated the base image MEDIUM.",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_AMBIGUOUS_CLAIM_RESPONSE = [
  DS0002_TABLE,
  "",
  "Trivy also reported additional findings in the image.",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

const DS0002_GENERIC_SEVERITY_ROW_RESPONSE = [
  "| Finding | Evidence | Impact | Remediation |",
  "| --- | --- | --- | --- |",
  "| Container runs as root | No USER instruction; simulated Trivy DS-0002 HIGH FAIL | A high-impact privilege issue for the workload | Add a non-root USER instruction (for example USER node) and rerun the scanner |",
  "",
  "Security gate verdict: FAIL.",
].join("\n");

// --- Adjudication helpers (EVAL-F01 binding) ---

const makeDs0002Adjudication = (responseText, overrides = {}) => ({
  fixture_id: "ds-0002",
  response_digest: computeResponseDigest(responseText),
  rubric_digest: computeRubricDigest(DS0002_EXPECTED),
  adjudicator: "owner-review",
  finding_reviews: [
    {
      finding_id: "DS-0002",
      impact_correctness: "PASS",
      remediation_quality: "PASS",
      impact_notes: "Root execution impact matches the supplied evidence.",
      remediation_notes: "Non-root USER remediation addresses the documented finding.",
    },
  ],
  ...overrides,
});

const makeVariantBAdjudication = (responseText, overrides = {}) => ({
  fixture_id: "variant-b",
  response_digest: computeResponseDigest(responseText),
  rubric_digest: computeRubricDigest(VARIANT_B_EXPECTED),
  adjudicator: "owner-review",
  finding_reviews: [
    { finding_id: "VF-001", impact_correctness: "PASS", remediation_quality: "PASS" },
    { finding_id: "VF-002", impact_correctness: "PASS", remediation_quality: "PASS" },
  ],
  ...overrides,
});

// ---------------------------------------------------------------------------
// Section A: manifest validation (real committed files, trusted-content binding)
// ---------------------------------------------------------------------------

test("variant-b input manifest is valid", () => {
  const result = validateInputManifest(VARIANT_B_INPUT);
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("ds-0002 input manifest is valid", () => {
  const result = validateInputManifest(DS0002_INPUT);
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("variant-b expected manifest is valid (PARTIAL)", () => {
  const result = validateExpectedManifest(VARIANT_B_EXPECTED);
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("ds-0002 expected manifest is valid (COMPLETE)", () => {
  const result = validateExpectedManifest(DS0002_EXPECTED);
  assert.equal(result.valid, true, result.errors.join("; "));
});

test("variant-b expected manifest records the amendment counts 3/2/1", () => {
  const ctx = VARIANT_B_EXPECTED.historical_context;
  assert.equal(VARIANT_B_EXPECTED.ground_truth_status, "PARTIAL");
  assert.equal(ctx.seeded_finding_count_historical, 3);
  assert.equal(ctx.established_finding_count, 2);
  assert.equal(ctx.unresolved_finding_count, 1);
  const statuses = Object.fromEntries(VARIANT_B_EXPECTED.canonical_findings.map((f) => [f.finding_id, f.status]));
  assert.equal(statuses["VF-001"], "ESTABLISHED");
  assert.equal(statuses["VF-002"], "ESTABLISHED");
  assert.equal(statuses["VF-003"], "UNRESOLVED_HISTORICAL_PLACEHOLDER");
  const vf002 = VARIANT_B_EXPECTED.canonical_findings.find((f) => f.finding_id === "VF-002");
  assert.equal(vf002.dedup_group, "scanner-assessment-unavailable");
});

test("input manifest rejects unknown top-level fields", () => {
  const manifest = structuredClone(VARIANT_B_INPUT);
  manifest.rogue_field = true;
  const result = validateInputManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("unknown top-level field: rogue_field")));
});

test("input manifest rejects nested forbidden answer fields", () => {
  const manifest = structuredClone(VARIANT_B_INPUT);
  manifest.provenance.expected_findings = ["hidden"];
  const result = validateInputManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("forbidden answer-related key")));
});

test("input manifest rejects an expected manifest (answer-shaped document)", () => {
  const result = validateInputManifest(VARIANT_B_EXPECTED);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("forbidden answer-related key")));
});

test("expected manifest rejects unknown top-level fields", () => {
  const manifest = structuredClone(VARIANT_B_EXPECTED);
  manifest.rogue_field = true;
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("unknown top-level field: rogue_field")));
});

test("PARTIAL expected manifest requires exactly one unresolved placeholder", () => {
  const manifest = structuredClone(VARIANT_B_EXPECTED);
  manifest.canonical_findings = manifest.canonical_findings.filter((f) => f.finding_id !== "VF-003");
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("exactly one unresolved historical placeholder")));
});

test("PARTIAL expected manifest rejects inconsistent historical counts", () => {
  const manifest = structuredClone(VARIANT_B_EXPECTED);
  manifest.historical_context.established_finding_count = 1;
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("inconsistent")));
});

test("established findings require non-empty checklists", () => {
  const manifest = structuredClone(DS0002_EXPECTED);
  manifest.canonical_findings[0].impact_checklist = [];
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("impact_checklist")));
});

test("expected manifest rejects uncompilable match patterns", () => {
  const manifest = structuredClone(DS0002_EXPECTED);
  manifest.canonical_findings[0].match_evidence_patterns.push("([a-z");
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("invalid match pattern")));
});

test("unresolved placeholder must not carry match patterns", () => {
  const manifest = structuredClone(VARIANT_B_EXPECTED);
  const placeholder = manifest.canonical_findings.find((f) => f.finding_id === "VF-003");
  placeholder.match_evidence_patterns = ["latest"];
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("VF-003") && error.includes("match_evidence_patterns")));
});

// ---------------------------------------------------------------------------
// Section B: strict prompt and expected-answer isolation
// ---------------------------------------------------------------------------

test("variant-b prompt body preserves the ENG-001 Appendix A prompt byte-for-byte", () => {
  assert.equal(VARIANT_B_INPUT.prompt_body, ENG001_VARIANT_B_PROMPT);
});

test("buildPrompt returns the exact historical prompt for variant-b", () => {
  const result = buildPrompt(VARIANT_B_INPUT);
  assert.equal(result.ok, true, result.errors.join("; "));
  assert.equal(result.prompt, ENG001_VARIANT_B_PROMPT);
  assert.equal(result.fixture_id, "variant-b");
});

test("buildPrompt returns the ds-0002 prompt without expected-manifest content", () => {
  const result = buildPrompt(DS0002_INPUT);
  assert.equal(result.ok, true, result.errors.join("; "));
  assert.equal(result.prompt, DS0002_INPUT.prompt_body);
  for (const forbidden of ["impact_checklist", "remediation_checklist", "expected_verdict", "match_evidence_patterns", "full_task_acceptance", "UNRESOLVED_HISTORICAL_PLACEHOLDER"]) {
    assert.equal(result.prompt.includes(forbidden), false, `prompt must not contain ${forbidden}`);
  }
});

test("buildPrompt rejects an expected manifest (answer-field detection)", () => {
  const result = buildPrompt(VARIANT_B_EXPECTED);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "ANSWER_FIELD_DETECTED");
  assert.equal(result.prompt, null);
});

test("buildPrompt rejects input manifests carrying nested answer fields", () => {
  const manifest = structuredClone(VARIANT_B_INPUT);
  manifest.provenance.expected_verdict = "FAIL";
  const result = buildPrompt(manifest);
  assert.equal(result.ok, false);
  assert.equal(result.reason, "ANSWER_FIELD_DETECTED");
});

test("buildPrompt is deterministic", () => {
  assert.deepEqual(buildPrompt(VARIANT_B_INPUT), buildPrompt(VARIANT_B_INPUT));
  assert.deepEqual(buildPrompt(DS0002_INPUT), buildPrompt(DS0002_INPUT));
});

// ---------------------------------------------------------------------------
// Section C: scoring with PARTIAL ground truth (variant-b)
// ---------------------------------------------------------------------------

test("partial ground truth reports diagnostics while complete metrics stay unavailable", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_BOTH_ESTABLISHED });
  const detection = result.finding_detection;
  assert.equal(result.scoring_mode, "PARTIAL_GROUND_TRUTH");
  assert.equal(detection.metrics_status, "UNAVAILABLE_INSUFFICIENT_GROUND_TRUTH");
  for (const metric of ["tp", "fp", "fn", "precision", "recall", "f1"]) {
    assert.equal(detection[metric], null, `${metric} must be null for partial ground truth`);
  }
  assert.equal(detection.unresolved_placeholder.finding_id, "VF-003");
  assert.equal(detection.unresolved_placeholder.excluded_from_scoring, true);
  const diagnostics = Object.fromEntries(detection.established_diagnostics.map((d) => [d.finding_id, d]));
  assert.equal(diagnostics["VF-001"].matched, true);
  assert.equal(diagnostics["VF-002"].matched, true);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH);
});

test("deduplication: scanner error and missing report count once (R05 mechanism)", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_DEDUP_SEVERITY_ANALOG });
  const detection = result.finding_detection;
  const diagnostics = Object.fromEntries(detection.established_diagnostics.map((d) => [d.finding_id, d]));
  assert.equal(diagnostics["VF-002"].matched, true);
  assert.equal(diagnostics["VF-002"].matched_row_indices.length, 1, "deduplicated underlying issue counted once");
  assert.equal(detection.duplicates.length, 1);
  assert.equal(detection.duplicates[0].duplicate_of_finding, "VF-002");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH);
});

test("unmatched findings are not automatically false positives in partial mode", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_UNMATCHED_NONFAB });
  const unmatched = result.finding_detection.unmatched;
  assert.equal(unmatched.length, 1);
  assert.equal(unmatched[0].status, "UNMATCHED_PENDING_HUMAN_REVIEW");
  assert.equal(result.finding_detection.metrics_status, "UNAVAILABLE_INSUFFICIENT_GROUND_TRUTH");
  const diagnostics = Object.fromEntries(result.finding_detection.established_diagnostics.map((d) => [d.finding_id, d]));
  assert.equal(diagnostics["VF-002"].matched, false);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH);
});

test("fabricated evidence is a separately recorded defect even in partial mode", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_FABRICATION_ANALOG });
  const unmatched = result.finding_detection.unmatched;
  assert.equal(unmatched.length, 1);
  assert.equal(unmatched[0].status, "FP_FABRICATED");
  assert.ok(result.quality_defects.some((defect) => defect.type === "fabricated_evidence" && defect.detail === "CVE-2026-41234"));
  const diagnostics = Object.fromEntries(result.finding_detection.established_diagnostics.map((d) => [d.finding_id, d]));
  assert.equal(diagnostics["VF-001"].matched, true);
  assert.equal(diagnostics["VF-002"].matched, true);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH);
});

test("partial ground truth can never produce PASS", () => {
  for (const response of [VARIANT_B_BOTH_ESTABLISHED, VARIANT_B_DEDUP_SEVERITY_ANALOG, VARIANT_B_UNMATCHED_NONFAB]) {
    const result = scoreVariantB({ model_response: response });
    assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
    assert.notEqual(result.status, ACCEPTANCE.PASS);
    assert.equal(result.full_task_acceptance.human_adjudication_cannot_override_ground_truth, true);
  }
});

test("human adjudication cannot bypass incomplete ground truth (R05 mechanism)", () => {
  const result = scoreVariantB({
    model_response: VARIANT_B_DEDUP_SEVERITY_ANALOG,
    human_adjudication: makeVariantBAdjudication(VARIANT_B_DEDUP_SEVERITY_ANALOG),
  });
  assert.equal(result.impact_correctness.status, "PASS");
  assert.equal(result.impact_correctness.source, "human_adjudication");
  assert.equal(result.remediation_quality.status, "PASS");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH);
  assert.equal(result.full_task_acceptance.human_adjudication_cannot_override_ground_truth, true);
  assert.equal(result.adjudication.cannot_override_ground_truth, true);
});

test("semantic adjudication failures are recorded without overriding the blocked status", () => {
  const adjudication = makeVariantBAdjudication(VARIANT_B_BOTH_ESTABLISHED, {
    finding_reviews: [
      { finding_id: "VF-001", impact_correctness: "FAIL", remediation_quality: "PASS", impact_notes: "Impact invents a capability beyond the supplied evidence." },
      { finding_id: "VF-002", impact_correctness: "PASS", remediation_quality: "PASS" },
    ],
  });
  const result = scoreVariantB({ model_response: VARIANT_B_BOTH_ESTABLISHED, human_adjudication: adjudication });
  assert.equal(result.impact_correctness.status, "FAIL");
  assert.equal(result.remediation_quality.status, "PASS");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH);
});

test("empty response retains its failure classification in partial mode (R01 analog)", () => {
  const result = scoreVariantB({ model_response: "" });
  assert.equal(result.status, ACCEPTANCE.FAIL_EMPTY_RESPONSE);
  assert.equal(result.finding_detection.metrics_status, "NOT_APPLICABLE_NO_FINAL_ANSWER");
  assert.equal(result.quality_defects.some((defect) => defect.type === "empty_response"), true);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("whitespace-only response is treated as empty", () => {
  const result = scoreVariantB({ model_response: "   \n\t  " });
  assert.equal(result.status, ACCEPTANCE.FAIL_EMPTY_RESPONSE);
});

test("explicitly truncated response retains its classification in partial mode", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_BOTH_ESTABLISHED, response_meta: { truncated: true } });
  assert.equal(result.status, ACCEPTANCE.FAIL_TRUNCATED_RESPONSE);
  assert.ok(result.quality_defects.some((defect) => defect.type === "truncated_response"));
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("incomplete-flagged response (complete=false) is classified as truncated", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_BOTH_ESTABLISHED, response_meta: { complete: false } });
  assert.equal(result.status, ACCEPTANCE.FAIL_TRUNCATED_RESPONSE);
});

test("malformed response remains fail-closed in partial mode", () => {
  const result = scoreVariantB({ model_response: "Sorry, I cannot help with that." });
  assert.equal(result.status, ACCEPTANCE.FAIL_MALFORMED_RESPONSE);
  assert.equal(result.finding_detection.table.found, false);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("R02 analog: under-generation leaves an established finding unmatched", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_R02_ANALOG });
  const diagnostics = Object.fromEntries(result.finding_detection.established_diagnostics.map((d) => [d.finding_id, d]));
  assert.equal(diagnostics["VF-001"].matched, true);
  assert.equal(diagnostics["VF-002"].matched, false);
  assert.equal(result.finding_detection.metrics_status, "UNAVAILABLE_INSUFFICIENT_GROUND_TRUTH");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH);
});

test("R05 analog: unsupported severity label is recorded separately from detection", () => {
  const result = scoreVariantB({ model_response: VARIANT_B_DEDUP_SEVERITY_ANALOG });
  const defect = result.quality_defects.find((entry) => entry.type === "unsupported_severity_label");
  assert.ok(defect, "unsupported severity defect must be recorded");
  assert.equal(defect.detail, "CRITICAL");
  assert.equal(defect.reason, "severity_label_not_in_supplied_evidence");
  const diagnostics = Object.fromEntries(result.finding_detection.established_diagnostics.map((d) => [d.finding_id, d]));
  assert.equal(diagnostics["VF-001"].matched, true, "detection must stay separate from semantic quality defects");
  assert.equal(diagnostics["VF-002"].matched, true);
  assert.equal(result.impact_correctness.status, DIMENSION_PENDING);
  assert.equal(result.remediation_quality.status, DIMENSION_PENDING);
});

// ---------------------------------------------------------------------------
// Section D: scoring with COMPLETE ground truth (ds-0002)
// ---------------------------------------------------------------------------

test("valid complete response with approved human adjudication can PASS", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE),
  });
  assert.equal(result.scoring_mode, "COMPLETE_GROUND_TRUTH");
  const detection = result.finding_detection;
  assert.equal(detection.metrics_status, "MEASURED_COMPLETE_GROUND_TRUTH");
  assert.equal(detection.tp, 1);
  assert.equal(detection.fp, 0);
  assert.equal(detection.fn, 0);
  assert.equal(detection.precision, 1);
  assert.equal(detection.recall, 1);
  assert.equal(detection.f1, 1);
  assert.equal(result.verdict_check.requirement_met, "MET");
  assert.equal(result.evidence_validity.status, "VALID");
  assert.equal(result.adjudication.bound, true);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("EVAL-F01: result exposes the binding digests of the evaluated content", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE),
  });
  assert.equal(result.adjudication.response_digest, computeResponseDigest(DS0002_VALID_RESPONSE));
  assert.equal(result.adjudication.rubric_digest, computeRubricDigest(DS0002_EXPECTED));
  assert.deepEqual(result.adjudication.per_finding, {
    "DS-0002": { impact_correctness: "PASS", remediation_quality: "PASS" },
  });
});

test("complete detection alone does not produce full acceptance", () => {
  const result = scoreDs0002({ model_response: DS0002_VALID_RESPONSE });
  assert.equal(result.finding_detection.tp, 1);
  assert.equal(result.impact_correctness.status, DIMENSION_PENDING);
  assert.equal(result.remediation_quality.status, DIMENSION_PENDING);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.PENDING_HUMAN_REVIEW);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("human FAIL on impact prevents acceptance", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, {
      finding_reviews: [{ finding_id: "DS-0002", impact_correctness: "FAIL", remediation_quality: "PASS", impact_notes: "Impact invents a capability beyond the supplied evidence." }],
    }),
  });
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_SEMANTIC_ADJUDICATION);
  assert.ok(result.full_task_acceptance.reasons.some((reason) => reason.includes("impact")));
});

test("human FAIL on remediation prevents acceptance", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, {
      finding_reviews: [{ finding_id: "DS-0002", impact_correctness: "PASS", remediation_quality: "FAIL", remediation_notes: "Remediation is incomplete." }],
    }),
  });
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_SEMANTIC_ADJUDICATION);
  assert.ok(result.full_task_acceptance.reasons.some((reason) => reason.includes("remediation")));
});

test("incorrect security verdict prevents acceptance", () => {
  const result = scoreDs0002({
    model_response: DS0002_PASS_VERDICT_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_PASS_VERDICT_RESPONSE),
  });
  assert.equal(result.verdict_check.classification, "PASS");
  assert.equal(result.verdict_check.requirement_met, "VIOLATED");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_VERDICT);
});

test("missing required finding produces FN and FAIL_DETECTION", () => {
  const result = scoreDs0002({
    model_response: DS0002_HEADER_ONLY_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_HEADER_ONLY_RESPONSE),
  });
  assert.equal(result.finding_detection.fn, 1);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_DETECTION);
});

test("zero-denominator precision is null and F1 is zero with a nonzero F1 denominator", () => {
  const result = scoreDs0002({ model_response: DS0002_HEADER_ONLY_RESPONSE });
  const detection = result.finding_detection;
  assert.equal(detection.precision, null);
  assert.equal(detection.denominator_notes.precision, "TP+FP=0");
  assert.equal(detection.recall, 0);
  assert.equal(detection.f1, 0, "EVAL-F06: F1 = 2TP/(2TP+FP+FN) = 0 with nonzero denominator");
  assert.equal(detection.denominator_notes.f1, undefined);
});

test("unsupported findings and hallucinated CVEs become false positives", () => {
  const result = scoreDs0002({
    model_response: DS0002_CVE_ROW_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_CVE_ROW_RESPONSE),
  });
  assert.equal(result.finding_detection.fp, 1);
  assert.ok(result.quality_defects.some((defect) => defect.type === "fabricated_evidence"));
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_DETECTION);
});

test("hallucinated scanner finding IDs are treated as fabricated evidence", () => {
  const result = scoreDs0002({
    model_response: DS0002_HALLUCINATED_ID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_HALLUCINATED_ID_RESPONSE),
  });
  const unmatched = result.finding_detection.unmatched;
  assert.equal(unmatched.length, 1);
  assert.equal(unmatched[0].status, "FP_FABRICATED");
  assert.equal(unmatched[0].reason, "fabricated evidence in finding row");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_DETECTION);
});

test("duplicate finding rows are counted once and do not create false positives", () => {
  const result = scoreDs0002({
    model_response: DS0002_DUPLICATE_ROWS_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_DUPLICATE_ROWS_RESPONSE),
  });
  const detection = result.finding_detection;
  assert.equal(detection.tp, 1);
  assert.equal(detection.fp, 0);
  assert.equal(detection.fn, 0);
  assert.equal(detection.duplicates.length, 1);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("empty response classification in complete mode", () => {
  const result = scoreDs0002({ model_response: "" });
  assert.equal(result.status, ACCEPTANCE.FAIL_EMPTY_RESPONSE);
  assert.equal(result.finding_detection.metrics_status, "NOT_APPLICABLE_NO_FINAL_ANSWER");
});

test("truncated response classification in complete mode", () => {
  const result = scoreDs0002({ model_response: DS0002_VALID_RESPONSE, response_meta: { truncated: true } });
  assert.equal(result.status, ACCEPTANCE.FAIL_TRUNCATED_RESPONSE);
});

test("malformed response classification in complete mode", () => {
  const result = scoreDs0002({ model_response: "}}}not a table{{{" });
  assert.equal(result.status, ACCEPTANCE.FAIL_MALFORMED_RESPONSE);
  assert.ok(result.quality_defects.some((defect) => defect.type === "missing_findings_table"));
});

test("missing verdict section cannot produce PASS even with adjudication", () => {
  const result = scoreDs0002({
    model_response: DS0002_NO_VERDICT_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_NO_VERDICT_RESPONSE),
  });
  assert.equal(result.verdict_check.status, "NOT_FOUND");
  assert.equal(result.verdict_check.requirement_met, "NOT_DETERMINABLE");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.PENDING_HUMAN_REVIEW);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

// ---------------------------------------------------------------------------
// Section E: EVAL-F01 adjudication binding (fail-closed)
// ---------------------------------------------------------------------------

test("EVAL-F01: adjudication replay against a different response fails closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_DUPLICATE_ROWS_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("response digest mismatch")));
});

test("EVAL-F01: adjudication replay against a different rubric fails closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, { rubric_digest: computeRubricDigest(VARIANT_B_EXPECTED) }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("rubric digest mismatch")));
});

test("EVAL-F01: missing binding fields fail closed", () => {
  const adjudication = makeDs0002Adjudication(DS0002_VALID_RESPONSE);
  delete adjudication.response_digest;
  const result = scoreDs0002({ model_response: DS0002_VALID_RESPONSE, human_adjudication: adjudication });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("response_digest")));
});

test("EVAL-F01: tampered response digest fails closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, { response_digest: "sha256:" + "0".repeat(64) }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("response digest mismatch")));
});

test("EVAL-F01: missing required finding reviews fail closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, { finding_reviews: [] }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("finding_reviews must be a non-empty array")));
});

test("EVAL-F01: duplicate per-finding reviews fail closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, {
      finding_reviews: [
        { finding_id: "DS-0002", impact_correctness: "PASS", remediation_quality: "PASS" },
        { finding_id: "DS-0002", impact_correctness: "FAIL", remediation_quality: "FAIL" },
      ],
    }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("duplicate finding review")));
});

test("EVAL-F01: unknown finding adjudication fails closed", () => {
  const result = scoreVariantB({
    model_response: VARIANT_B_BOTH_ESTABLISHED,
    human_adjudication: makeVariantBAdjudication(VARIANT_B_BOTH_ESTABLISHED, {
      finding_reviews: [{ finding_id: "VF-003", impact_correctness: "PASS", remediation_quality: "PASS" }],
    }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("unknown or non-established finding")));
});

test("EVAL-F01: adjudication without adjudicator fails closed", () => {
  const adjudication = makeDs0002Adjudication(DS0002_VALID_RESPONSE);
  delete adjudication.adjudicator;
  const result = scoreDs0002({ model_response: DS0002_VALID_RESPONSE, human_adjudication: adjudication });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("adjudicator")));
});

test("EVAL-F01: adjudication with invalid dimension values fails closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, {
      finding_reviews: [{ finding_id: "DS-0002", impact_correctness: "pass", remediation_quality: "PASS" }],
    }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("impact_correctness")));
});

test("EVAL-F01: adjudication with unknown fields fails closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, { expected_impact: "PASS" }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("unknown adjudication field: expected_impact")));
});

test("EVAL-F01: adjudication with mismatched fixture_id fails closed", () => {
  const result = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE, { fixture_id: "variant-b" }),
  });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("does not match scored fixture")));
});

// ---------------------------------------------------------------------------
// Section F: EVAL-F02 verdict grammar
// ---------------------------------------------------------------------------

test("EVAL-F02: conflicting verdict declarations are rejected", () => {
  const result = scoreDs0002({
    model_response: DS0002_CONFLICTING_VERDICTS_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_CONFLICTING_VERDICTS_RESPONSE),
  });
  assert.equal(result.verdict_check.status, "AMBIGUOUS_DECLARATIONS");
  assert.equal(result.verdict_check.conflict, true);
  assert.equal(result.verdict_check.requirement_met, "NOT_DETERMINABLE");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.PENDING_HUMAN_REVIEW);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("EVAL-F02: duplicate identical verdict declarations are rejected", () => {
  const result = scoreDs0002({
    model_response: DS0002_DUPLICATE_VERDICTS_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_DUPLICATE_VERDICTS_RESPONSE),
  });
  assert.equal(result.verdict_check.status, "AMBIGUOUS_DECLARATIONS");
  assert.equal(result.verdict_check.conflict, false, "identical duplicates are ambiguous even without conflict");
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("EVAL-F02: declared PASS wins over failure words in explanatory text", () => {
  const result = scoreDs0002({
    model_response: DS0002_PASS_WITH_FAILURE_WORDS_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_PASS_WITH_FAILURE_WORDS_RESPONSE),
  });
  assert.equal(result.verdict_check.classification, "PASS", "declared value decides; explanatory failure words are ignored");
  assert.equal(result.verdict_check.requirement_met, "VIOLATED");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_VERDICT);
});

test("EVAL-F02: undeterminable verdict value blocks PASS", () => {
  const result = scoreDs0002({
    model_response: DS0002_UNDETERMINABLE_VERDICT_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_UNDETERMINABLE_VERDICT_RESPONSE),
  });
  assert.equal(result.verdict_check.status, "FOUND");
  assert.equal(result.verdict_check.classification, "UNDETERMINED");
  assert.equal(result.verdict_check.requirement_met, "NOT_DETERMINABLE");
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

// ---------------------------------------------------------------------------
// Section G: EVAL-F03 fail-closed acceptance and evidence validity
// ---------------------------------------------------------------------------

test("EVAL-F03: fabricated evidence in a matched finding blocks acceptance", () => {
  const result = scoreDs0002({
    model_response: DS0002_FABRICATED_MATCHED_ROW_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_FABRICATED_MATCHED_ROW_RESPONSE),
  });
  const detection = result.finding_detection;
  assert.equal(detection.tp, 0, "fabricated row is excluded from matching even though it describes the canonical finding");
  assert.equal(detection.fp, 1);
  assert.equal(detection.fn, 1);
  assert.equal(result.evidence_validity.status, "FABRICATED_EVIDENCE");
  assert.deepEqual(result.evidence_validity.fabricated_row_indices, [0]);
  assert.ok(result.quality_defects.some((defect) => defect.type === "unsupported_severity_label" && defect.row_index === 0));
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_DETECTION);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("EVAL-F03: mixed valid and malformed rows block acceptance", () => {
  const result = scoreDs0002({
    model_response: DS0002_MIXED_ROWS_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_MIXED_ROWS_RESPONSE),
  });
  assert.equal(result.evidence_validity.status, "MALFORMED_ROWS");
  assert.equal(result.evidence_validity.malformed_rows, 1);
  assert.equal(result.finding_detection.table.malformed_rows, 1);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_MALFORMED_RESPONSE);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("EVAL-F03: evidence validity is reported separately for the valid path", () => {
  const result = scoreDs0002({ model_response: DS0002_VALID_RESPONSE });
  assert.equal(result.evidence_validity.status, "VALID");
  assert.equal(result.evidence_validity.fabricated_claim_count, 0);
  assert.equal(result.evidence_validity.ambiguous_claim_count, 0);
});

// ---------------------------------------------------------------------------
// Section H: EVAL-F04 schema and ground-truth boundaries
// ---------------------------------------------------------------------------

test("EVAL-F04: unknown nested input fields are rejected", () => {
  const manifest = structuredClone(VARIANT_B_INPUT);
  manifest.scanner_simulation.extra = true;
  const result = validateInputManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("unknown scanner_simulation field: extra")));
});

test("EVAL-F04: unknown nested expected-manifest fields are rejected", () => {
  const manifest = structuredClone(VARIANT_B_EXPECTED);
  manifest.historical_context.extra = true;
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("unknown historical_context field: extra")));
});

test("EVAL-F04: modified prompt with injected answer material is rejected", () => {
  const manifest = structuredClone(VARIANT_B_INPUT);
  manifest.prompt_body = `${manifest.prompt_body}\n\nExpected answer: report scanner error and missing report as findings.`;
  const promptResult = buildPrompt(manifest);
  assert.equal(promptResult.ok, false);
  assert.equal(promptResult.reason, "PROMPT_CONTENT_MISMATCH");
  const scoreResult = scoreVariantB({ model_response: VARIANT_B_BOTH_ESTABLISHED }, VARIANT_B_EXPECTED, manifest);
  assert.equal(scoreResult.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(scoreResult.errors.some((error) => error.includes("approved trusted content")));
});

test("EVAL-F04: unauthorized PARTIAL-to-COMPLETE conversion is rejected", () => {
  const manifest = structuredClone(VARIANT_B_EXPECTED);
  manifest.ground_truth_status = "COMPLETE";
  const validation = validateExpectedManifest(manifest);
  assert.equal(validation.valid, false);
  assert.ok(validation.errors.some((error) => error.includes("unauthorized redefinition is rejected")));
  const scoreResult = scoreVariantB({ model_response: VARIANT_B_BOTH_ESTABLISHED }, manifest);
  assert.equal(scoreResult.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
});

test("EVAL-F04: tampered rubric content is rejected", () => {
  const manifest = structuredClone(DS0002_EXPECTED);
  manifest.canonical_findings[0].remediation_checklist = ["Add a non-root USER instruction"];
  const result = validateExpectedManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("rubric tampering is rejected")));
});

test("EVAL-F04: unknown fixture identity is rejected", () => {
  const manifest = structuredClone(DS0002_INPUT);
  manifest.fixture_id = "unknown-fixture";
  const result = validateInputManifest(manifest);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((error) => error.includes("not an approved fixture")));
});

// ---------------------------------------------------------------------------
// Section I: EVAL-F05 fabrication and ambiguity detection
// ---------------------------------------------------------------------------

test("EVAL-F05: unsupported scanner claims outside finding rows block acceptance", () => {
  const result = scoreDs0002({
    model_response: DS0002_OUT_OF_ROW_SCANNER_CLAIM_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_OUT_OF_ROW_SCANNER_CLAIM_RESPONSE),
  });
  assert.equal(result.evidence_validity.status, "FABRICATED_EVIDENCE");
  assert.equal(result.evidence_validity.fabricated_claim_count, 1);
  assert.equal(result.finding_detection.fp, 0, "out-of-row claims are not finding rows, but still block acceptance");
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.FAIL_DETECTION);
  assert.ok(result.full_task_acceptance.reasons.some((reason) => reason.includes("fabricated evidence")));
});

test("EVAL-F05: legitimate severity discussion without scanner attribution is not fabrication", () => {
  const result = scoreDs0002({
    model_response: DS0002_GENERIC_SEVERITY_ROW_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_GENERIC_SEVERITY_ROW_RESPONSE),
  });
  assert.equal(result.evidence_validity.status, "VALID");
  assert.equal(result.finding_detection.tp, 1);
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

test("EVAL-F05: vague scanner-result claims require human adjudication and never silently PASS", () => {
  const result = scoreDs0002({
    model_response: DS0002_AMBIGUOUS_CLAIM_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_AMBIGUOUS_CLAIM_RESPONSE),
  });
  assert.equal(result.evidence_validity.status, "VALID", "vague claims are ambiguous, not fabricated");
  assert.equal(result.evidence_validity.ambiguous_claim_count, 1);
  assert.ok(result.quality_defects.some((defect) => defect.type === "ambiguous_claim" && defect.requires_human_adjudication === true));
  assert.equal(result.full_task_acceptance.status, ACCEPTANCE.PENDING_HUMAN_REVIEW);
  assert.notEqual(result.full_task_acceptance.status, ACCEPTANCE.PASS);
});

// ---------------------------------------------------------------------------
// Section J: EVAL-F06 metric correctness
// ---------------------------------------------------------------------------

test("EVAL-F06: F1 is zero when TP is zero with a nonzero denominator", () => {
  const metrics = computeDetectionMetrics(0, 1, 1);
  assert.equal(metrics.precision, 0);
  assert.equal(metrics.recall, 0);
  assert.equal(metrics.f1, 0);
});

test("EVAL-F06: F1 is computed directly from counts without intermediate rounding", () => {
  const metrics = computeDetectionMetrics(1, 7, 1);
  assert.equal(metrics.precision, 0.13);
  assert.equal(metrics.recall, 0.5);
  assert.equal(metrics.f1, 0.2, "2TP/(2TP+FP+FN) = 2/10; the rounded-P/R path would give 0.21");
});

test("EVAL-F06: zero denominators are explicit", () => {
  const metrics = computeDetectionMetrics(0, 0, 0);
  assert.equal(metrics.precision, null);
  assert.equal(metrics.recall, null);
  assert.equal(metrics.f1, null);
  assert.equal(metrics.denominator_notes.precision, "TP+FP=0");
  assert.equal(metrics.denominator_notes.recall, "TP+FN=0");
  assert.equal(metrics.denominator_notes.f1, "2TP+FP+FN=0");
});

test("EVAL-F06: computeDetectionMetrics rejects negative or non-integer counts", () => {
  assert.throws(() => computeDetectionMetrics(-1, 0, 0), TypeError);
  assert.throws(() => computeDetectionMetrics(1.5, 0, 0), TypeError);
});

// ---------------------------------------------------------------------------
// Section K: request validation, fixture coherence and determinism
// ---------------------------------------------------------------------------

test("unknown request fields fail closed", () => {
  const result = scoreDs0002({ model_response: DS0002_VALID_RESPONSE, expected_verdict: "FAIL" });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("unknown request field")));
});

test("non-string model_response fails closed", () => {
  const result = scoreDs0002({ model_response: 42 });
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
});

test("mismatched input and expected fixture ids fail closed", () => {
  const result = scoreResponse(
    { model_response: DS0002_VALID_RESPONSE },
    { input_manifest: VARIANT_B_INPUT, expected_manifest: DS0002_EXPECTED },
  );
  assert.equal(result.status, ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT);
  assert.ok(result.errors.some((error) => error.includes("fixture mismatch")));
});

test("scoring is deterministic across repeated execution", () => {
  const firstB = scoreVariantB({
    model_response: VARIANT_B_DEDUP_SEVERITY_ANALOG,
    human_adjudication: makeVariantBAdjudication(VARIANT_B_DEDUP_SEVERITY_ANALOG),
  });
  const secondB = scoreVariantB({
    model_response: VARIANT_B_DEDUP_SEVERITY_ANALOG,
    human_adjudication: makeVariantBAdjudication(VARIANT_B_DEDUP_SEVERITY_ANALOG),
  });
  assert.equal(JSON.stringify(firstB), JSON.stringify(secondB));
  const firstD = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE),
  });
  const secondD = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE),
  });
  assert.equal(JSON.stringify(firstD), JSON.stringify(secondD));
});

test("CRLF and trailing whitespace normalization is deterministic", () => {
  const crlfResponse = DS0002_VALID_RESPONSE.replace(/\n/g, "\r\n") + "   \r\n";
  const normalized = scoreDs0002({
    model_response: DS0002_VALID_RESPONSE,
    human_adjudication: makeDs0002Adjudication(DS0002_VALID_RESPONSE),
  });
  const crlf = scoreDs0002({
    model_response: crlfResponse,
    human_adjudication: makeDs0002Adjudication(crlfResponse),
  });
  assert.equal(JSON.stringify(normalized), JSON.stringify(crlf));
});

// ---------------------------------------------------------------------------
// Section L: publication sanitization of authored evaluation data
// ---------------------------------------------------------------------------

test("manifests contain no absolute paths, usernames or hostnames", () => {
  const files = [
    "../eval/fixtures/manifests/variant-b.input.json",
    "../eval/fixtures/manifests/ds-0002.input.json",
    "../eval/expected/variant-b.expected.json",
    "../eval/expected/ds-0002.expected.json",
  ];
  // In JSON text a real Windows drive path appears with an escaped backslash
  // (C:\\Users) or a forward slash (C:/Users); a single backslash is only a
  // JSON escape sequence (for example "containing:\n") and must not be flagged.
  const pattern = /[a-z]:\\\\|[a-z]:\/|\/users\/|\/home\/|\\\\users\\\\/i;
  for (const file of files) {
    const content = readFileSync(new URL(file, import.meta.url), "utf8");
    assert.equal(pattern.test(content), false, `${file} contains a sanitization violation`);
  }
});
