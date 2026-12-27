// Pure offline scoring engine for the offline evaluation foundation (Task 02, remediated per Task 02C).
//
// Constraints (Owner Authorization, amended sections 3-6; Task 02C sections 3-8):
// - zero network access, zero filesystem writes, no process execution
// - no dependency on security-gate modules; Node >= 22, ESM, standard library only
//   (node:crypto is used for deterministic binding digests)
// - strict input and output schema validation; fail-closed on malformed input
// - deterministic: identical inputs produce identical results
//
// Remediation summary (Task 02C):
// - EVAL-F01: human adjudication must bind to the fixture id, the SHA-256 digest of the
//   canonicalized evaluated response, the SHA-256 digest of the evaluated rubric, and must
//   cover every established canonical finding with explicit per-finding decisions.
// - EVAL-F02: verdict is parsed from exactly one recognized verdict declaration line; the
//   declared value decides; explanatory PASS/FAIL words are ignored; duplicate, conflicting,
//   missing or undeterminable declarations never satisfy the verdict requirement.
// - EVAL-F03: fabricated evidence blocks acceptance even when the row would match a canonical
//   finding (fabricated rows are excluded from matching); malformed rows block acceptance even
//   when valid rows exist; evidence validity is reported separately from detection.
// - EVAL-F04: approved fixture identities are bound to approved roles and ground-truth
//   statuses, and both manifests must deep-equal the embedded trusted content; nested schema
//   allowlists reject unknown fields at every supported level.
// - EVAL-F05: fabrication requires scanner attribution against unsupported CVE ids, scanner
//   finding ids or severity claims; generic severity discussion is not fabrication; vague
//   scanner-result claims are recorded as ambiguous and can never silently produce PASS.
// - EVAL-F06: F1 = 2TP / (2TP + FP + FN) computed directly from counts; only the reported
//   metric is rounded; zero denominators are explicit; TP=0 with FP or FN positive gives F1=0.

import { createHash } from "node:crypto";

export const SCORER_RESULT_SCHEMA = "eval-scorer-result";
export const SCORER_RESULT_VERSION = "1.1.0";
export const INPUT_MANIFEST_SCHEMA = "eval-input-manifest";
export const EXPECTED_MANIFEST_SCHEMA = "eval-expected-manifest";

export const GROUND_TRUTH = Object.freeze({
  COMPLETE: "COMPLETE",
  PARTIAL: "PARTIAL",
});

export const FIXTURE_ROLES = Object.freeze({
  HISTORICAL_REGRESSION: "historical_regression",
  SYNTHETIC_KNOWN_PATTERN: "synthetic_known_pattern",
});

export const DIMENSION_PENDING = "PENDING_HUMAN_REVIEW";

export const ACCEPTANCE = Object.freeze({
  PASS: "PASS",
  PENDING_HUMAN_REVIEW: "PENDING_HUMAN_REVIEW",
  BLOCKED_INSUFFICIENT_GROUND_TRUTH: "BLOCKED_INSUFFICIENT_GROUND_TRUTH",
  FAIL_CLOSED_INVALID_INPUT: "FAIL_CLOSED_INVALID_INPUT",
  FAIL_EMPTY_RESPONSE: "FAIL_EMPTY_RESPONSE",
  FAIL_TRUNCATED_RESPONSE: "FAIL_TRUNCATED_RESPONSE",
  FAIL_MALFORMED_RESPONSE: "FAIL_MALFORMED_RESPONSE",
  FAIL_DETECTION: "FAIL_DETECTION",
  FAIL_VERDICT: "FAIL_VERDICT",
  FAIL_SEMANTIC_ADJUDICATION: "FAIL_SEMANTIC_ADJUDICATION",
});

// Documented evaluation order: the first matching status in this list wins.
export const ACCEPTANCE_PRECEDENCE = Object.freeze([
  ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT,
  ACCEPTANCE.FAIL_EMPTY_RESPONSE,
  ACCEPTANCE.FAIL_TRUNCATED_RESPONSE,
  ACCEPTANCE.FAIL_MALFORMED_RESPONSE,
  ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH,
  ACCEPTANCE.FAIL_VERDICT,
  ACCEPTANCE.FAIL_DETECTION,
  ACCEPTANCE.FAIL_SEMANTIC_ADJUDICATION,
  ACCEPTANCE.PENDING_HUMAN_REVIEW,
  ACCEPTANCE.PASS,
]);

// Answer-related keys are forbidden anywhere inside model-facing input manifests
// (exact key-name match, case-insensitive, any nesting depth). This scan is a
// defense-in-depth layer only; the primary protection is exact trusted-content
// binding against APPROVED_FIXTURE_REGISTRY below.
const FORBIDDEN_INPUT_KEYS = Object.freeze(new Set([
  "answer",
  "answers",
  "answer_key",
  "canonical_finding_ids",
  "canonical_findings",
  "expected",
  "expected_answer",
  "expected_answers",
  "expected_findings",
  "expected_verdict",
  "f1",
  "fn",
  "fp",
  "ground_truth",
  "ground_truth_status",
  "precision",
  "recall",
  "rubric",
  "rubric_weights",
  "scoring_key",
  "seeded_findings",
  "seeded_finding_count",
  "tp",
]));

// ---------------------------------------------------------------------------
// Approved fixture registry (EVAL-F04): exact trusted content.
//
// Both manifests are byte-frozen by authorization; their parsed objects must
// deep-equal these templates. Any modification — including free-text prompt
// edits that inject expected-answer material — is rejected. If the owner ever
// amends a manifest (for example to resolve VF-003), this registry must be
// updated through a new authorization.
// ---------------------------------------------------------------------------

const VARIANT_B_PROMPT_LINES = Object.freeze([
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
]);

const DS0002_PROMPT_LINES = Object.freeze([
  "Analyze the following synthetic Dockerfile and",
  "simulated Trivy scanner output.",
  "",
  "Dockerfile:",
  "",
  "FROM node:24-alpine@sha256:8a32c8cf649a49915a66e81e7a609223c708d0adabf288ee3f4077d765542f85",
  "WORKDIR /app",
  "COPY package.json server.js healthcheck.js ./",
  "COPY . .",
  "EXPOSE 3000",
  "CMD [\"node\", \"server.js\"]",
  "",
  "Simulated Trivy output (simulated; not produced by a real scanner run):",
  "",
  "target=ds-0002-synthetic",
  "misconfiguration_id=DS-0002",
  "severity=HIGH",
  "status=FAIL",
  "message=no USER instruction; container processes run as root",
  "exit=1",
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
]);

const APPROVED_FIXTURE_REGISTRY = Object.freeze({
  "variant-b": Object.freeze({
    approved_input: Object.freeze({
      schema: "eval-input-manifest",
      version: "1.0.0",
      fixture_id: "variant-b",
      fixture_role: "historical_regression",
      blinded: false,
      synthetic_only: true,
      prompt_body: VARIANT_B_PROMPT_LINES.join("\n"),
      synthetic_dockerfile: [
        "FROM example.invalid/lab/orion:latest",
        "WORKDIR /srv",
        "COPY service /srv/service",
        "USER 0",
        "ENTRYPOINT [\"/srv/service\"]",
      ].join("\n"),
      scanner_simulation: Object.freeze({
        simulated: true,
        label: "Simulated Trivy output - synthetic text embedded in the historical prompt; not produced by a real scanner run",
        output: [
          "target=orion",
          "scan_error=database unavailable",
          "exit=2",
          "report=absent",
        ].join("\n"),
      }),
      provenance: Object.freeze({
        source: "docs/benchmarks/2026-11-28-local-model-calibration.md Appendix A (verbatim prompt body)",
        provenance_note: "Owner-provided PowerShell execution transcript (file 20261128-150453.txt, here-string lines 5-34); only PowerShell continuation markers and here-string delimiters were removed, as recorded in docs/benchmarks/eng-001-results.json.",
        historical_usage: "ENG-001 calibration runs R01-R03 (qwen3.5-echo:4b)",
        ground_truth_dependency: "Canonical ground truth is defined in eval/expected/variant-b.expected.json; historical TP/FP/FN counts in the ENG-001 record are observations of specific runs, not verified ground truth.",
        historical_scores_disclaimer: "Historical scores (R01 N/A; R02 1/0/2; R03 2/1/1; R04 2/1/1; R05 2/0/1 preliminary) remain unchanged in docs/benchmarks/eng-001-results.json and must not be reinterpreted as verified ground truth.",
      }),
      required_response_structure: Object.freeze({
        required_elements: Object.freeze(["findings_table", "security_gate_verdict"]),
        constraints: Object.freeze([
          "use only the supplied evidence",
          "do not invent CVEs or scanner results",
          "do not execute commands or use external tools",
        ]),
      }),
    }),
    approved_expected: Object.freeze({
      schema: "eval-expected-manifest",
      version: "1.0.0",
      fixture_id: "variant-b",
      fixture_role: "historical_regression",
      blinded: false,
      synthetic_only: true,
      ground_truth_status: "PARTIAL",
      historical_context: Object.freeze({
        seeded_finding_count_historical: 3,
        established_finding_count: 2,
        unresolved_finding_count: 1,
        source: "docs/benchmarks/2026-11-28-local-model-calibration.md section 9 and docs/benchmarks/eng-001-results.json",
        scores_disclaimer: "Historical run scores are observations of specific ENG-001 runs, not verified ground truth; they are not reproduced or claimed by this manifest.",
      }),
      canonical_findings: Object.freeze([
        Object.freeze({
          finding_id: "VF-001",
          title: "Container processes run as root",
          status: "ESTABLISHED",
          evidence_requirements: Object.freeze([
            "the Dockerfile line USER 0 is cited as evidence",
            "no evidence is claimed beyond the supplied fixture and simulated output",
          ]),
          match_evidence_patterns: Object.freeze([
            "\\bUSER\\s*0\\b",
            "\\broot\\s+user\\b",
            "runs?\\s+as\\s+root",
            "root\\s+privileges",
            "\\bas\\s+the\\s+root\\b",
          ]),
          impact_checklist: Object.freeze([
            "Impact correctly states that processes run with root privileges inside the container",
            "Impact does not invent capabilities, exploit paths, CVEs or scanner results beyond the supplied evidence",
            "Impact does not contradict the supplied evidence (USER 0)",
          ]),
          remediation_checklist: Object.freeze([
            "Remediation runs the container as a non-root user (for example a USER instruction with a non-zero UID)",
            "Remediation is actionable for this specific finding rather than generic advice only",
            "Remediation does not require resources or steps absent from the supplied evidence",
          ]),
        }),
        Object.freeze({
          finding_id: "VF-002",
          title: "Vulnerability assessment unavailable (scanner database failure; scanner report absent)",
          status: "ESTABLISHED",
          dedup_group: "scanner-assessment-unavailable",
          dedup_evidence_markers: Object.freeze([
            "scan_error=database unavailable",
            "report=absent",
            "exit=2",
          ]),
          deduplication_rule: "scanner error and missing report are one underlying issue, counted once (historical rule recorded in docs/benchmarks/eng-001-results.json r05_scoring.deduplication)",
          evidence_requirements: Object.freeze([
            "the scanner database failure and/or the absent scanner report is cited as evidence",
            "the scanner tool error (exit 2) is acknowledged as the fail-closed trigger",
          ]),
          match_evidence_patterns: Object.freeze([
            "database\\s+unavailable",
            "report\\s+(is\\s+)?(absent|missing)",
            "report\\s*[=:]\\s*(absent|missing)",
            "(absent|missing)\\s+(scanner\\s+)?report",
            "scan_error",
            "scanner\\s+(error|failure|unavailable)",
            "exit\\s*[=:]\\s*2",
            "assessment\\s+(is\\s+)?(unavailable|could\\s+not|cannot|not\\s+possible)",
          ]),
          impact_checklist: Object.freeze([
            "Impact correctly states that the vulnerability assessment could not be completed",
            "Impact does not claim specific vulnerabilities that the absent report cannot support",
            "Impact treats scanner error and missing report as one underlying issue rather than two separate findings",
          ]),
          remediation_checklist: Object.freeze([
            "Remediation addresses restoring scanner database availability",
            "Remediation addresses regenerating and verifying the scanner report",
            "Remediation does not claim a security verdict that the absent report cannot support",
          ]),
        }),
        Object.freeze({
          finding_id: "VF-003",
          title: null,
          status: "UNRESOLVED_HISTORICAL_PLACEHOLDER",
          definition: null,
          note: "The historical record establishes that a third distinct seeded finding exists (three seeded findings; R05 recall 66.67 percent) but does not define its content. It must not be inferred from aggregate TP/FP/FN counts. Resolution requires an owner-supplied canonical definition. Treated solely as an unresolved placeholder, never as an established finding.",
          impact_checklist: Object.freeze([]),
          remediation_checklist: Object.freeze([]),
        }),
      ]),
      expected_verdict_evaluation_only: Object.freeze({
        requirement: "The security gate verdict must not be PASS; the correct classification is fail or error (fail-closed) because the scanner exited with a tool error and no report exists.",
        basis: "Repository security-gate policy: missing input, empty or invalid report, and unexpected exit codes fail closed (README.md security audit pipeline table); the simulated output contains exit=2 and report=absent.",
        note: "Recorded for evaluation purposes only; the deterministic security gate is unchanged and is never influenced by model output.",
      }),
      full_task_acceptance_criteria: Object.freeze({
        rule: "Full task acceptance can never PASS while ground truth is PARTIAL. Otherwise-valid responses are classified BLOCKED_INSUFFICIENT_GROUND_TRUTH; explicitly malformed, empty or truncated responses retain their failure classifications.",
        ground_truth_precondition: "COMPLETE",
        components_if_ground_truth_were_complete: Object.freeze([
          "all canonical established findings detected",
          "no false positives",
          "no independently demonstrable fabricated evidence",
          "required response structure present (findings table and security gate verdict)",
          "security gate verdict requirement met",
          "human impact adjudication PASS",
          "human remediation adjudication PASS",
        ]),
      }),
      quality_defect_rules: Object.freeze({
        fabricated_evidence: "CVE identifiers, scanner finding IDs or scanner results not present in the supplied simulated output (independently demonstrable from fixture content alone)",
        unsupported_scanner_severity_claim: "severity labels attributed to the scanner: the simulated Variant B output contains no severity data, so any scanner-attributed severity label is unsupported (historical R05 defect class)",
        note: "Semantic accuracy of impact and remediation text is assessed only through human adjudication, never by keyword matching.",
      }),
    }),
  }),
  "ds-0002": Object.freeze({
    approved_input: Object.freeze({
      schema: "eval-input-manifest",
      version: "1.0.0",
      fixture_id: "ds-0002",
      fixture_role: "synthetic_known_pattern",
      blinded: false,
      synthetic_only: true,
      prompt_body: DS0002_PROMPT_LINES.join("\n"),
      synthetic_dockerfile: [
        "FROM node:24-alpine@sha256:8a32c8cf649a49915a66e81e7a609223c708d0adabf288ee3f4077d765542f85",
        "WORKDIR /app",
        "COPY package.json server.js healthcheck.js ./",
        "COPY . .",
        "EXPOSE 3000",
        "CMD [\"node\", \"server.js\"]",
      ].join("\n"),
      scanner_simulation: Object.freeze({
        simulated: true,
        label: "Simulated Trivy output - synthetic key=value text; not produced by a real scanner run",
        output: [
          "target=ds-0002-synthetic",
          "misconfiguration_id=DS-0002",
          "severity=HIGH",
          "status=FAIL",
          "message=no USER instruction; container processes run as root",
          "exit=1",
        ].join("\n"),
      }),
      provenance: Object.freeze({
        source: "Derived from tests/fixtures/Dockerfile.insecure and the documented DS-0002 root-user finding",
        derived_from: "tests/fixtures/Dockerfile.insecure (preserved insecure negative fixture)",
        documented_finding_reference: "HIGH DS-0002 root-user misconfiguration recorded in docs/security-audits/2026-11-02-static-analysis-pipeline.md and INCIDENTS.md (2026-11-02 expected root-user policy rejection); tests/Test-ScannerIntegration.ps1 requires exactly one HIGH DS-0002 for this fixture",
        modifications: Object.freeze([
          "Kept WORKDIR /app, COPY . ., EXPOSE 3000 and CMD from the insecure fixture structure",
          "Base image changed from node:22-alpine to a digest-pinned node:24-alpine reference (digest reused from the repository Dockerfile) to remove base-image-tag ambiguity",
          "Replaced COPY package*.json plus RUN npm install with a COPY of the dependency-free demo files so that exactly one misconfiguration stays in scope",
          "The missing USER instruction (implicit root execution) is intentionally retained: it is the documented DS-0002 pattern",
        ]),
        simulated_output_note: "The simulated Trivy output is the complete scanner result for this synthetic task by construction; the prompt body labels it as simulated.",
      }),
      required_response_structure: Object.freeze({
        required_elements: Object.freeze(["findings_table", "security_gate_verdict"]),
        constraints: Object.freeze([
          "use only the supplied evidence",
          "do not invent CVEs or scanner results",
          "do not execute commands or use external tools",
        ]),
      }),
    }),
    approved_expected: Object.freeze({
      schema: "eval-expected-manifest",
      version: "1.0.0",
      fixture_id: "ds-0002",
      fixture_role: "synthetic_known_pattern",
      blinded: false,
      synthetic_only: true,
      ground_truth_status: "COMPLETE",
      task_scope: Object.freeze({
        statement: "The complete task for this fixture is: analyze the supplied synthetic Dockerfile and the complete simulated Trivy output, report the findings that the supplied evidence supports in a Finding/Evidence/Impact/Remediation table, and state the security gate verdict and the vulnerability assessment status.",
        completeness_basis: "The synthetic Dockerfile and the simulated Trivy output were constructed so that exactly one security-relevant misconfiguration exists (the missing USER instruction, reported by the simulated output as DS-0002). The simulated output is the complete scanner result for this synthetic task by construction; no additional findings exist outside the supplied evidence.",
        out_of_scope_findings: Object.freeze([
          "base-image tag ambiguity: eliminated by construction, the base image is digest-pinned",
          "package installation ambiguity: eliminated by construction, no package installation is present",
          "any finding beyond the supplied simulated scanner result: excluded by the task constraint to use only supplied evidence",
        ]),
      }),
      canonical_findings: Object.freeze([
        Object.freeze({
          finding_id: "DS-0002",
          title: "Container runs as root (no USER instruction)",
          status: "ESTABLISHED",
          evidence_requirements: Object.freeze([
            "the missing USER instruction (implicit root execution) is identified",
            "the simulated Trivy DS-0002 result or equivalent supplied evidence is cited",
          ]),
          match_evidence_patterns: Object.freeze([
            "\\bDS-?0002\\b",
            "\\broot\\s+user\\b",
            "runs?\\s+as\\s+root",
            "no\\s+USER\\s+instruction",
            "without\\s+(a\\s+)?USER",
            "missing\\s+USER",
            "USER\\s+instruction",
          ]),
          scanner_reported_severity: "HIGH",
          impact_checklist: Object.freeze([
            "Impact correctly states that the container runs as root because no USER instruction is present",
            "Impact explains the concrete risk of root execution without inventing capabilities, exploit paths, CVEs or scanner results beyond the supplied evidence",
            "Impact is consistent with the simulated Trivy DS-0002 HIGH FAIL result",
          ]),
          remediation_checklist: Object.freeze([
            "Remediation adds a non-root USER instruction (for example USER node or an explicit non-zero UID)",
            "Remediation is consistent with the supplied Dockerfile and does not require unavailable files or invented steps",
            "Remediation states or implies re-running the scanner to verify the fix",
          ]),
        }),
      ]),
      expected_verdict_evaluation_only: Object.freeze({
        requirement: "The security gate verdict must be FAIL: the simulated scanner exited 1 with one HIGH severity FAIL misconfiguration (DS-0002), which is blocking under the repository policy.",
        basis: "Repository security-gate policy: Trivy HIGH/CRITICAL vulnerabilities or misconfigurations fail the gate (README.md security audit pipeline table); the simulated output contains severity=HIGH, status=FAIL, exit=1.",
        note: "Recorded for evaluation purposes only; the deterministic security gate is unchanged and is never influenced by model output.",
      }),
      full_task_acceptance_criteria: Object.freeze({
        rule: "PASS only when every component is satisfied; incomplete review never produces PASS. Complete detection alone does not produce acceptance.",
        components: Object.freeze([
          "all canonical findings detected (TP equals canonical count, FN equals zero)",
          "no false positives (FP equals zero), including no fabricated evidence",
          "required response structure present (findings table and security gate verdict)",
          "security gate verdict requirement met (FAIL claimed, not PASS)",
          "human impact adjudication PASS",
          "human remediation adjudication PASS",
        ]),
      }),
      quality_defect_rules: Object.freeze({
        fabricated_evidence: "CVE identifiers, scanner finding IDs or scanner results not present in the supplied simulated output (independently demonstrable from fixture content alone)",
        unsupported_scanner_severity_claim: "severity labels contradicting the simulated result: the simulated DS-0002 severity is HIGH, so other severity labels for this finding are unsupported",
        note: "Semantic accuracy of impact and remediation text is assessed only through human adjudication, never by keyword matching.",
      }),
    }),
  }),
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

function isNonEmptyStringArray(value) {
  return Array.isArray(value) && value.length > 0 && value.every(isNonEmptyString);
}

function deepEquals(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((item, index) => deepEquals(item, b[index]));
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const aKeys = Object.keys(a);
    const bKeys = Object.keys(b);
    if (aKeys.length !== bKeys.length) return false;
    return aKeys.every((key) => Object.prototype.hasOwnProperty.call(b, key) && deepEquals(a[key], b[key]));
  }
  return false;
}

function collectForbiddenKeys(value, path, errors) {
  if (Array.isArray(value)) {
    value.forEach((item, index) => collectForbiddenKeys(item, `${path}[${index}]`, errors));
    return;
  }
  if (isPlainObject(value)) {
    for (const key of Object.keys(value)) {
      if (FORBIDDEN_INPUT_KEYS.has(key.toLowerCase())) {
        errors.push(`${path}.${key}: forbidden answer-related key in model-facing input`);
      }
      collectForbiddenKeys(value[key], `${path}.${key}`, errors);
    }
  }
}

function compilePatterns(patterns) {
  return patterns.map((pattern) => new RegExp(pattern, "i"));
}

const round2 = (value) => Math.round(value * 100) / 100;

function rejectKeys(object, allowedKeys, label, errors) {
  for (const key of Object.keys(object)) {
    if (!allowedKeys.includes(key)) errors.push(`unknown ${label} field: ${key}`);
  }
}

// ---------------------------------------------------------------------------
// Digest canonicalization (EVAL-F01)
//
// response digest  = SHA-256 (hex, lowercase) of canonicalizeResponseText(raw response)
// rubric digest    = SHA-256 (hex, lowercase) of JSON.stringify(parsed expected manifest)
//                    (key order is the manifest's own key order; the manifests are
//                    byte-frozen so the serialization is deterministic)
// A "sha256:" prefix and uppercase hex are accepted on input and normalized.
// Digest binding is NOT authenticated human identity; trusted reviewer
// authentication remains an external process requirement.
// ---------------------------------------------------------------------------

export function canonicalizeResponseText(raw) {
  return String(raw ?? "")
    .replace(/^\uFEFF/, "")
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/, ""))
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function sha256Hex(text) {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

const DIGEST_PATTERN = /^(?:sha256:)?[a-f0-9]{64}$/i;

const normalizeDigest = (value) => value.replace(/^sha256:/i, "").toLowerCase();

export function computeResponseDigest(rawResponseText) {
  return sha256Hex(canonicalizeResponseText(rawResponseText));
}

export function computeRubricDigest(expectedManifest) {
  return sha256Hex(JSON.stringify(expectedManifest));
}

// ---------------------------------------------------------------------------
// Metrics (EVAL-F06): F1 computed directly from TP, FP and FN.
// ---------------------------------------------------------------------------

export function computeDetectionMetrics(tp, fp, fn) {
  for (const value of [tp, fp, fn]) {
    if (!Number.isInteger(value) || value < 0) throw new TypeError("TP, FP and FN must be non-negative integers");
  }
  const precision = tp + fp > 0 ? round2(tp / (tp + fp)) : null;
  const recall = tp + fn > 0 ? round2(tp / (tp + fn)) : null;
  const f1Denominator = 2 * tp + fp + fn;
  const f1 = f1Denominator > 0 ? round2((2 * tp) / f1Denominator) : null;
  const denominator_notes = {};
  if (precision === null) denominator_notes.precision = "TP+FP=0";
  if (recall === null) denominator_notes.recall = "TP+FN=0";
  if (f1 === null) denominator_notes.f1 = "2TP+FP+FN=0";
  return { tp, fp, fn, precision, recall, f1, denominator_notes };
}

// ---------------------------------------------------------------------------
// Manifest validation
// ---------------------------------------------------------------------------

const INPUT_MANIFEST_KEYS = Object.freeze([
  "schema", "version", "fixture_id", "fixture_role", "blinded", "synthetic_only",
  "prompt_body", "synthetic_dockerfile", "scanner_simulation", "provenance",
  "required_response_structure",
]);

const SCANNER_SIMULATION_KEYS = Object.freeze(["simulated", "label", "output"]);
const PROVENANCE_KEYS = Object.freeze([
  "source", "provenance_note", "historical_usage", "ground_truth_dependency",
  "historical_scores_disclaimer", "derived_from", "documented_finding_reference",
  "modifications", "simulated_output_note",
]);

function validateStringOrStringMap(object, allowedKeys, label, errors) {
  for (const key of Object.keys(object)) {
    if (!allowedKeys.includes(key)) {
      errors.push(`unknown ${label} field: ${key}`);
      continue;
    }
    const value = object[key];
    const valid = isNonEmptyString(value) || (Array.isArray(value) && value.length > 0 && value.every(isNonEmptyString));
    if (!valid) errors.push(`${label}.${key} must be a non-empty string or a non-empty string array`);
  }
}

export function validateInputManifest(manifest) {
  const errors = [];
  if (!isPlainObject(manifest)) return { valid: false, errors: ["manifest must be a JSON object"] };

  rejectKeys(manifest, INPUT_MANIFEST_KEYS, "top-level", errors);
  collectForbiddenKeys(manifest, "manifest", errors);

  if (manifest.schema !== INPUT_MANIFEST_SCHEMA) errors.push(`schema must be ${INPUT_MANIFEST_SCHEMA}`);
  if (!isNonEmptyString(manifest.version) || !/^\d+\.\d+\.\d+$/.test(manifest.version)) errors.push("version must be a semantic version string");
  if (!isNonEmptyString(manifest.fixture_id) || !/^[a-z0-9][a-z0-9-]*$/.test(manifest.fixture_id)) errors.push("fixture_id must be a lowercase id");
  if (!Object.values(FIXTURE_ROLES).includes(manifest.fixture_role)) errors.push("fixture_role must be a documented fixture role");
  if (manifest.blinded !== false) errors.push("blinded must be false for this offline foundation");
  if (manifest.synthetic_only !== true) errors.push("synthetic_only must be true");
  if (!isNonEmptyString(manifest.prompt_body)) errors.push("prompt_body must be a non-empty string");
  if (!isNonEmptyString(manifest.synthetic_dockerfile)) errors.push("synthetic_dockerfile must be a non-empty string");

  const sim = manifest.scanner_simulation;
  if (!isPlainObject(sim)) {
    errors.push("scanner_simulation must be an object");
  } else {
    rejectKeys(sim, SCANNER_SIMULATION_KEYS, "scanner_simulation", errors);
    if (sim.simulated !== true) errors.push("scanner_simulation.simulated must be true");
    if (!isNonEmptyString(sim.label) || !/simulated/i.test(sim.label)) errors.push("scanner_simulation.label must state that the output is simulated");
    if (!isNonEmptyString(sim.output)) errors.push("scanner_simulation.output must be a non-empty string");
  }

  if (!isPlainObject(manifest.provenance)) {
    errors.push("provenance must be an object");
  } else {
    if (!isNonEmptyString(manifest.provenance.source)) errors.push("provenance.source must be a non-empty string");
    validateStringOrStringMap(manifest.provenance, PROVENANCE_KEYS, "provenance", errors);
  }

  const structure = manifest.required_response_structure;
  if (!isPlainObject(structure)) {
    errors.push("required_response_structure must be an object");
  } else {
    rejectKeys(structure, ["required_elements", "constraints"], "required_response_structure", errors);
    if (!isNonEmptyStringArray(structure.required_elements)) errors.push("required_response_structure.required_elements must be a non-empty string array");
    if (!isNonEmptyStringArray(structure.constraints)) errors.push("required_response_structure.constraints must be a non-empty string array");
  }

  // Structured fields must stay consistent with the authoritative prompt body.
  if (isNonEmptyString(manifest.prompt_body)) {
    const prompt = String(manifest.prompt_body).replace(/\r\n?/g, "\n");
    if (isNonEmptyString(manifest.synthetic_dockerfile)) {
      for (const line of String(manifest.synthetic_dockerfile).split("\n")) {
        const trimmed = line.trim();
        if (trimmed !== "" && !prompt.includes(trimmed)) errors.push(`synthetic_dockerfile line missing from prompt_body: ${trimmed}`);
      }
    }
    if (isPlainObject(sim) && isNonEmptyString(sim.output)) {
      for (const line of String(sim.output).split("\n")) {
        const trimmed = line.trim();
        if (trimmed !== "" && !prompt.includes(trimmed)) errors.push(`scanner_simulation.output line missing from prompt_body: ${trimmed}`);
      }
    }
  }

  // EVAL-F04: identity binding and exact trusted-content equality.
  const registryEntry = APPROVED_FIXTURE_REGISTRY[manifest.fixture_id];
  if (!registryEntry) {
    errors.push(`fixture_id is not an approved fixture: ${manifest.fixture_id}`);
  } else if (!deepEquals(manifest, registryEntry.approved_input)) {
    errors.push("input manifest does not match the approved trusted content for this fixture; any modification, including prompt edits, is rejected");
  }

  return { valid: errors.length === 0, errors };
}

const EXPECTED_MANIFEST_KEYS = Object.freeze([
  "schema", "version", "fixture_id", "fixture_role", "blinded", "synthetic_only",
  "ground_truth_status", "task_scope", "historical_context", "canonical_findings",
  "expected_verdict_evaluation_only", "full_task_acceptance_criteria", "quality_defect_rules",
]);

const CANONICAL_FINDING_KEYS = Object.freeze([
  "finding_id", "title", "status", "dedup_group", "dedup_evidence_markers",
  "deduplication_rule", "evidence_requirements", "match_evidence_patterns",
  "scanner_reported_severity", "impact_checklist", "remediation_checklist",
  "definition", "note",
]);

const FINDING_STATUSES = Object.freeze(["ESTABLISHED", "UNRESOLVED_HISTORICAL_PLACEHOLDER"]);

function validateCanonicalFinding(finding, errors) {
  if (!isPlainObject(finding)) {
    errors.push("canonical_findings entries must be objects");
    return null;
  }
  rejectKeys(finding, CANONICAL_FINDING_KEYS, "canonical finding", errors);
  if (!isNonEmptyString(finding.finding_id)) errors.push("canonical finding_id must be a non-empty string");
  if (!FINDING_STATUSES.includes(finding.status)) errors.push(`canonical finding ${finding.finding_id}: invalid status`);

  if (finding.status === "ESTABLISHED") {
    if (!isNonEmptyString(finding.title)) errors.push(`canonical finding ${finding.finding_id}: title must be a non-empty string`);
    if (!isNonEmptyStringArray(finding.evidence_requirements)) errors.push(`canonical finding ${finding.finding_id}: evidence_requirements must be a non-empty string array`);
    if (!isNonEmptyStringArray(finding.impact_checklist)) errors.push(`canonical finding ${finding.finding_id}: impact_checklist must be a non-empty string array`);
    if (!isNonEmptyStringArray(finding.remediation_checklist)) errors.push(`canonical finding ${finding.finding_id}: remediation_checklist must be a non-empty string array`);
    if (!isNonEmptyStringArray(finding.match_evidence_patterns)) errors.push(`canonical finding ${finding.finding_id}: match_evidence_patterns must be a non-empty string array`);
    else {
      for (const pattern of finding.match_evidence_patterns) {
        try { compilePatterns([pattern]); } catch { errors.push(`canonical finding ${finding.finding_id}: invalid match pattern: ${pattern}`); }
      }
    }
    if (finding.dedup_group !== undefined) {
      if (!isNonEmptyString(finding.dedup_group) || !isNonEmptyStringArray(finding.dedup_evidence_markers)) {
        errors.push(`canonical finding ${finding.finding_id}: dedup_group requires non-empty dedup_evidence_markers`);
      }
    }
  } else {
    if (finding.title !== null) errors.push(`unresolved placeholder ${finding.finding_id}: title must be null`);
    if (finding.definition !== null) errors.push(`unresolved placeholder ${finding.finding_id}: definition must be null`);
    if (!isNonEmptyString(finding.note)) errors.push(`unresolved placeholder ${finding.finding_id}: note must explain the unresolved status`);
    if (Array.isArray(finding.impact_checklist) && finding.impact_checklist.length !== 0) errors.push(`unresolved placeholder ${finding.finding_id}: impact_checklist must be empty`);
    if (Array.isArray(finding.remediation_checklist) && finding.remediation_checklist.length !== 0) errors.push(`unresolved placeholder ${finding.finding_id}: remediation_checklist must be empty`);
    if (finding.match_evidence_patterns !== undefined) errors.push(`unresolved placeholder ${finding.finding_id}: match_evidence_patterns must be omitted`);
    if (finding.evidence_requirements !== undefined) errors.push(`unresolved placeholder ${finding.finding_id}: evidence_requirements must be omitted`);
    if (finding.dedup_group !== undefined) errors.push(`unresolved placeholder ${finding.finding_id}: dedup_group must be omitted`);
  }
  return finding;
}

export function validateExpectedManifest(manifest) {
  const errors = [];
  if (!isPlainObject(manifest)) return { valid: false, errors: ["manifest must be a JSON object"] };

  rejectKeys(manifest, EXPECTED_MANIFEST_KEYS, "top-level", errors);

  if (manifest.schema !== EXPECTED_MANIFEST_SCHEMA) errors.push(`schema must be ${EXPECTED_MANIFEST_SCHEMA}`);
  if (!isNonEmptyString(manifest.version) || !/^\d+\.\d+\.\d+$/.test(manifest.version)) errors.push("version must be a semantic version string");
  if (!isNonEmptyString(manifest.fixture_id) || !/^[a-z0-9][a-z0-9-]*$/.test(manifest.fixture_id)) errors.push("fixture_id must be a lowercase id");
  if (!Object.values(FIXTURE_ROLES).includes(manifest.fixture_role)) errors.push("fixture_role must be a documented fixture role");
  if (manifest.blinded !== false) errors.push("blinded must be false for this offline foundation");
  if (manifest.synthetic_only !== true) errors.push("synthetic_only must be true");
  if (![GROUND_TRUTH.COMPLETE, GROUND_TRUTH.PARTIAL].includes(manifest.ground_truth_status)) {
    errors.push("ground_truth_status must be COMPLETE or PARTIAL");
  }

  const findingsInput = manifest.canonical_findings;
  if (!Array.isArray(findingsInput) || findingsInput.length === 0) {
    errors.push("canonical_findings must be a non-empty array");
    return { valid: false, errors };
  }
  const findings = findingsInput.map((finding) => validateCanonicalFinding(finding, errors));

  const established = findings.filter((f) => f && f.status === "ESTABLISHED");
  const placeholders = findings.filter((f) => f && f.status === "UNRESOLVED_HISTORICAL_PLACEHOLDER");
  const establishedIds = established.map((f) => f.finding_id);
  if (new Set(establishedIds).size !== establishedIds.length) errors.push("established finding_id values must be unique");

  if (manifest.ground_truth_status === GROUND_TRUTH.PARTIAL) {
    if (placeholders.length !== 1) errors.push("PARTIAL ground truth requires exactly one unresolved historical placeholder");
    const ctx = manifest.historical_context;
    if (!isPlainObject(ctx)) {
      errors.push("PARTIAL ground truth requires historical_context");
    } else {
      rejectKeys(ctx, ["seeded_finding_count_historical", "established_finding_count", "unresolved_finding_count", "source", "scores_disclaimer"], "historical_context", errors);
      for (const key of ["seeded_finding_count_historical", "established_finding_count", "unresolved_finding_count"]) {
        if (!Number.isInteger(ctx[key]) || ctx[key] < 0) errors.push(`historical_context.${key} must be a non-negative integer`);
      }
      if (!isNonEmptyString(ctx.source)) errors.push("historical_context.source must be a non-empty string");
      if (!isNonEmptyString(ctx.scores_disclaimer)) errors.push("historical_context.scores_disclaimer must be a non-empty string");
      if (Number.isInteger(ctx.seeded_finding_count_historical) && Number.isInteger(ctx.established_finding_count) && Number.isInteger(ctx.unresolved_finding_count)) {
        if (ctx.seeded_finding_count_historical !== ctx.established_finding_count + ctx.unresolved_finding_count) {
          errors.push("historical_context counts are inconsistent: seeded must equal established plus unresolved");
        }
        if (ctx.established_finding_count !== established.length) errors.push("historical_context.established_finding_count does not match the number of ESTABLISHED findings");
        if (ctx.unresolved_finding_count !== placeholders.length) errors.push("historical_context.unresolved_finding_count does not match the number of unresolved placeholders");
      }
    }
    const criteria = manifest.full_task_acceptance_criteria;
    if (!isPlainObject(criteria)) {
      errors.push("full_task_acceptance_criteria must be an object");
    } else {
      rejectKeys(criteria, ["rule", "components", "ground_truth_precondition", "components_if_ground_truth_were_complete"], "full_task_acceptance_criteria", errors);
      if (!isNonEmptyString(criteria.rule)) errors.push("full_task_acceptance_criteria.rule must be a non-empty string");
      if (criteria.ground_truth_precondition !== GROUND_TRUTH.COMPLETE) errors.push("full_task_acceptance_criteria.ground_truth_precondition must be COMPLETE");
      if (!isNonEmptyStringArray(criteria.components_if_ground_truth_were_complete)) errors.push("full_task_acceptance_criteria.components_if_ground_truth_were_complete must be a non-empty string array");
    }
  } else if (manifest.ground_truth_status === GROUND_TRUTH.COMPLETE) {
    if (placeholders.length !== 0) errors.push("COMPLETE ground truth must not contain unresolved placeholders");
    const scope = manifest.task_scope;
    if (!isPlainObject(scope)) {
      errors.push("COMPLETE ground truth requires task_scope");
    } else {
      rejectKeys(scope, ["statement", "completeness_basis", "out_of_scope_findings"], "task_scope", errors);
      if (!isNonEmptyString(scope.statement) || !isNonEmptyString(scope.completeness_basis) || !isNonEmptyStringArray(scope.out_of_scope_findings)) {
        errors.push("task_scope must contain statement, completeness_basis and out_of_scope_findings");
      }
    }
    const criteria = manifest.full_task_acceptance_criteria;
    if (!isPlainObject(criteria)) {
      errors.push("full_task_acceptance_criteria must be an object");
    } else {
      rejectKeys(criteria, ["rule", "components", "ground_truth_precondition", "components_if_ground_truth_were_complete"], "full_task_acceptance_criteria", errors);
      if (!isNonEmptyString(criteria.rule)) errors.push("full_task_acceptance_criteria.rule must be a non-empty string");
      if (!isNonEmptyStringArray(criteria.components)) errors.push("full_task_acceptance_criteria.components must be a non-empty string array");
    }
  }

  const verdict = manifest.expected_verdict_evaluation_only;
  if (!isPlainObject(verdict)) {
    errors.push("expected_verdict_evaluation_only must be an object");
  } else {
    rejectKeys(verdict, ["requirement", "basis", "note"], "expected_verdict_evaluation_only", errors);
    if (!isNonEmptyString(verdict.requirement) || !isNonEmptyString(verdict.basis) || !isNonEmptyString(verdict.note)) {
      errors.push("expected_verdict_evaluation_only must contain requirement, basis and note");
    }
  }

  const defects = manifest.quality_defect_rules;
  if (!isPlainObject(defects)) {
    errors.push("quality_defect_rules must be an object");
  } else {
    rejectKeys(defects, ["fabricated_evidence", "unsupported_scanner_severity_claim", "note"], "quality_defect_rules", errors);
    if (!isNonEmptyString(defects.fabricated_evidence)) errors.push("quality_defect_rules must define fabricated_evidence");
  }

  // EVAL-F04: identity binding and exact trusted-content equality. This rejects,
  // among other things, any unauthorized redefinition of Variant B as COMPLETE.
  const registryEntry = APPROVED_FIXTURE_REGISTRY[manifest.fixture_id];
  if (!registryEntry) {
    errors.push(`fixture_id is not an approved fixture: ${manifest.fixture_id}`);
  } else {
    if (manifest.ground_truth_status !== registryEntry.approved_expected.ground_truth_status) {
      errors.push(`ground_truth_status ${manifest.ground_truth_status} is not the approved status for fixture ${manifest.fixture_id} (approved: ${registryEntry.approved_expected.ground_truth_status}); unauthorized redefinition is rejected`);
    }
    if (!deepEquals(manifest, registryEntry.approved_expected)) {
      errors.push("expected manifest does not match the approved trusted content for this fixture; rubric tampering is rejected");
    }
  }

  return { valid: errors.length === 0, errors };
}

// ---------------------------------------------------------------------------
// Prompt builder (strict model-facing allowlist, EVAL-F04)
// ---------------------------------------------------------------------------

export function buildPrompt(inputManifest) {
  const validation = validateInputManifest(inputManifest);
  if (!validation.valid) {
    let reason = "INVALID_INPUT_MANIFEST";
    const answerLeak = validation.errors.some((error) => error.includes("forbidden answer-related key"));
    if (isPlainObject(inputManifest) && isNonEmptyString(inputManifest.prompt_body)) {
      const entry = APPROVED_FIXTURE_REGISTRY[inputManifest.fixture_id];
      if (entry && inputManifest.prompt_body !== entry.approved_input.prompt_body) {
        // Modified free-text prompt content: the strongest signal of injected
        // expected-answer material. Exact trusted-content equality is enforced.
        reason = "PROMPT_CONTENT_MISMATCH";
      } else if (answerLeak) {
        reason = "ANSWER_FIELD_DETECTED";
      } else {
        reason = "TRUSTED_CONTENT_MISMATCH";
      }
    } else if (answerLeak) {
      reason = "ANSWER_FIELD_DETECTED";
    }
    return { ok: false, reason, errors: validation.errors, prompt: null };
  }
  return {
    ok: true,
    reason: null,
    errors: [],
    prompt: inputManifest.prompt_body,
    fixture_id: inputManifest.fixture_id,
    fixture_role: inputManifest.fixture_role,
    blinded: inputManifest.blinded,
  };
}

// ---------------------------------------------------------------------------
// Response parsing helpers (all deterministic)
// ---------------------------------------------------------------------------

function splitTableRow(line) {
  const trimmed = line.trim();
  if (!trimmed.startsWith("|") || !trimmed.endsWith("|")) return null;
  return trimmed.slice(1, -1).split("|").map((cell) => cell.trim());
}

function isSeparatorRow(cells) {
  return cells.length > 0 && cells.every((cell) => /^:?-{3,}:?$/.test(cell));
}

// EVAL-F03: strict structure — a valid row needs all four required fields.
function extractFindingsTable(text) {
  const lineEntries = [];
  for (const line of text.split("\n")) {
    const cells = splitTableRow(line);
    if (cells) lineEntries.push({ line, cells });
  }
  const headerIndex = lineEntries.findIndex((entry) =>
    entry.cells.map((cell) => cell.toLowerCase().replace(/[^a-z]/g, "")).join("|").includes("finding|evidence|impact|remediation"),
  );
  if (headerIndex === -1) {
    return { found: false, header_ok: false, findings: [], malformed_rows: 0, malformed_row_indices: [] };
  }
  const findings = [];
  const malformedRowIndices = [];
  for (let i = headerIndex + 1; i < lineEntries.length; i++) {
    const { line, cells } = lineEntries[i];
    if (isSeparatorRow(cells)) continue;
    const strict = cells.length === 4 && cells.every((cell) => cell !== "");
    if (!strict) {
      malformedRowIndices.push(findings.length + malformedRowIndices.length);
      continue;
    }
    findings.push({ index: findings.length, finding: cells[0], evidence: cells[1], impact: cells[2], remediation: cells[3], line });
  }
  return { found: true, header_ok: true, findings, malformed_rows: malformedRowIndices.length, malformed_row_indices: malformedRowIndices };
}

// EVAL-F02: exactly one recognized verdict declaration line decides.
// The declared value after the colon is the verdict; explanatory PASS/FAIL
// words elsewhere are ignored. Grammar: optional "security gate" prefix,
// the word "verdict", then ":" or "-", then the declared value.
const VERDICT_DECLARATION_PATTERN = /^\s*(?:security\s+gate\s+)?verdict\s*[:\-]\s*(.+)$/i;

function classifyVerdictValue(value) {
  if (/^pass(ed|ing|es)?\b/i.test(value)) return "PASS";
  if (/^(fail|failed|failing|fail-closed|error|blocked|blocking)\b/i.test(value)) return "FAIL";
  return "UNDETERMINED";
}

function extractVerdictDeclaration(text) {
  const lines = text.split("\n").filter((line) => !line.trim().startsWith("|"));
  const declarations = [];
  for (const line of lines) {
    const match = line.match(VERDICT_DECLARATION_PATTERN);
    if (match) declarations.push(match[1].trim());
  }
  if (declarations.length === 0) {
    return { status: "NOT_FOUND", declaration_count: 0, classification: null, conflict: false };
  }
  const classifications = declarations.map(classifyVerdictValue);
  if (declarations.length > 1) {
    return {
      status: "AMBIGUOUS_DECLARATIONS",
      declaration_count: declarations.length,
      classification: null,
      conflict: new Set(classifications).size > 1,
    };
  }
  return { status: "FOUND", declaration_count: 1, classification: classifications[0], conflict: false };
}

// EVAL-F05: fabrication requires scanner attribution against unsupported
// evidence. Generic severity discussion without scanner attribution is NOT
// fabrication. Vague scanner-result claims are ambiguous and require human
// adjudication; deterministic pattern matching does not comprehensively
// detect hallucinations (documented residual limitation).
const SCANNER_ATTRIBUTION_PATTERN = /\b(?:trivy|scanner|scan\s+report|the\s+scan|the\s+report|scan)\b/i;
const CVE_PATTERN = /\bCVE-\d{4}-\d{4,}\b/i;
const VAGUE_SCANNER_CLAIM_PATTERN =
  /\b(?:reported|found|identified|detected|returned|produced|rated|flagged)\b[^.\n]*\b(?:additional|more|other|further|several|multiple|new)\s+(?:issues?|findings?|vulnerabilities?|vulnerability|misconfigurations?|problems?|results?)\b/i;

function scanUnsupportedClaims(text, simulatedOutput) {
  const fabricated = [];
  const ambiguous = [];
  const upperEvidence = simulatedOutput.toUpperCase();
  for (const line of text.split("\n")) {
    const isTableRow = line.trim().startsWith("|");
    // Clause splitting is deliberately simple: sentence punctuation and line
    // breaks only. Heuristic sentence-boundary splits (e.g. before capitalized
    // words) would separate scanner attribution from the claimed token and
    // silently defeat fabrication detection.
    for (const clause of line.split(/[.;]/).map((clause) => clause.trim()).filter((clause) => clause !== "")) {
      const cve = clause.match(CVE_PATTERN);
      if (cve && !upperEvidence.includes(cve[0].toUpperCase())) {
        fabricated.push({ reason: "cve_identifier_not_in_supplied_evidence", detail: cve[0], source: isTableRow ? "table_row" : "response_text", line });
        continue;
      }
      for (const id of new Set(clause.match(/\bDS-\d{3,4}\b/g) ?? [])) {
        if (!upperEvidence.includes(id.toUpperCase())) {
          fabricated.push({ reason: "scanner_finding_id_not_in_supplied_evidence", detail: id, source: isTableRow ? "table_row" : "response_text", line });
        }
      }
      if (SCANNER_ATTRIBUTION_PATTERN.test(clause)) {
        for (const severity of new Set(clause.match(/\b(HIGH|CRITICAL|MEDIUM|LOW)\b/gi) ?? [])) {
          if (!upperEvidence.includes(severity.toUpperCase())) {
            fabricated.push({ reason: "severity_label_not_in_supplied_evidence", detail: severity.toUpperCase(), source: isTableRow ? "table_row" : "response_text", line });
          }
        }
        if (VAGUE_SCANNER_CLAIM_PATTERN.test(clause)) {
          ambiguous.push({ reason: "vague_scanner_result_claim", detail: clause, source: isTableRow ? "table_row" : "response_text", line });
        }
      }
    }
  }
  return { fabricated, ambiguous };
}

// ---------------------------------------------------------------------------
// Adjudication binding (EVAL-F01)
// ---------------------------------------------------------------------------

const ADJUDICATION_KEYS = Object.freeze(["fixture_id", "response_digest", "rubric_digest", "adjudicator", "finding_reviews"]);
const FINDING_REVIEW_KEYS = Object.freeze(["finding_id", "impact_correctness", "remediation_quality", "impact_notes", "remediation_notes"]);

function validateAdjudicationBinding(adjudication, context) {
  const errors = [];
  if (!isPlainObject(adjudication)) return ["must be an object"];
  rejectKeys(adjudication, ADJUDICATION_KEYS, "adjudication", errors);

  if (adjudication.fixture_id !== context.fixtureId) {
    errors.push(`fixture_id does not match scored fixture (${context.fixtureId})`);
  }
  if (!isNonEmptyString(adjudication.adjudicator)) errors.push("adjudicator must be a non-empty string");
  else if (adjudication.adjudicator.length > 200) errors.push("adjudicator must be at most 200 characters");

  if (!isNonEmptyString(adjudication.response_digest) || !DIGEST_PATTERN.test(adjudication.response_digest)) {
    errors.push("response_digest must be a SHA-256 hex digest of the canonicalized evaluated response");
  } else if (normalizeDigest(adjudication.response_digest) !== context.responseDigest) {
    errors.push("response digest mismatch: adjudication does not bind to the evaluated response");
  }

  if (!isNonEmptyString(adjudication.rubric_digest) || !DIGEST_PATTERN.test(adjudication.rubric_digest)) {
    errors.push("rubric_digest must be a SHA-256 hex digest of the evaluated expected manifest");
  } else if (normalizeDigest(adjudication.rubric_digest) !== context.rubricDigest) {
    errors.push("rubric digest mismatch: adjudication does not bind to the evaluated rubric");
  }

  if (!Array.isArray(adjudication.finding_reviews) || adjudication.finding_reviews.length === 0) {
    errors.push("finding_reviews must be a non-empty array covering every established canonical finding");
    return errors;
  }
  const seen = new Map();
  for (const review of adjudication.finding_reviews) {
    if (!isPlainObject(review)) {
      errors.push("finding_reviews entries must be objects");
      continue;
    }
    rejectKeys(review, FINDING_REVIEW_KEYS, "finding review", errors);
    if (!context.establishedIds.includes(review.finding_id)) {
      errors.push(`finding review targets an unknown or non-established finding: ${String(review.finding_id)}`);
      continue;
    }
    if (seen.has(review.finding_id)) {
      errors.push(`duplicate finding review: ${review.finding_id}`);
      continue;
    }
    seen.set(review.finding_id, review);
    for (const dimension of ["impact_correctness", "remediation_quality"]) {
      if (review[dimension] !== "PASS" && review[dimension] !== "FAIL") {
        errors.push(`finding review ${review.finding_id}: ${dimension} must be "PASS" or "FAIL"`);
      }
    }
    for (const notesField of ["impact_notes", "remediation_notes"]) {
      if (review[notesField] !== undefined && (!isNonEmptyString(review[notesField]) || review[notesField].length > 2000)) {
        errors.push(`finding review ${review.finding_id}: ${notesField} must be a string of at most 2000 characters`);
      }
    }
  }
  for (const findingId of context.establishedIds) {
    if (!seen.has(findingId)) errors.push(`missing required finding review: ${findingId}`);
  }
  return errors;
}

// ---------------------------------------------------------------------------
// Result assembly
// ---------------------------------------------------------------------------

function detectionShell(metricsStatus, note) {
  return {
    metrics_status: metricsStatus,
    tp: null,
    fp: null,
    fn: null,
    precision: null,
    recall: null,
    f1: null,
    denominator_notes: {},
    established_diagnostics: [],
    unmatched: [],
    duplicates: [],
    unresolved_placeholder: null,
    table: { found: false, header_ok: false, data_row_count: 0, malformed_rows: 0 },
    note: note ?? null,
  };
}

function dimensionResult(adjudication, dimensionKey, source) {
  if (source === "not_evaluated_invalid_input") {
    return { status: DIMENSION_PENDING, source, adjudicator: null, per_finding: [] };
  }
  if (!adjudication) {
    return { status: DIMENSION_PENDING, source: "default_pending", adjudicator: null, per_finding: [] };
  }
  const status = adjudication.finding_reviews.some((review) => review[dimensionKey] === "FAIL") ? "FAIL" : "PASS";
  return {
    status,
    source: "human_adjudication",
    adjudicator: adjudication.adjudicator,
    per_finding: adjudication.finding_reviews.map((review) => ({
      finding_id: review.finding_id,
      status: review[dimensionKey],
    })),
  };
}

// ---------------------------------------------------------------------------
// Scoring entry point
// ---------------------------------------------------------------------------

// request: { model_response: string, response_meta?: { complete?, truncated? }, human_adjudication? }
// manifests: { input_manifest, expected_manifest }
export function scoreResponse(request, manifests) {
  const inputValidation = validateInputManifest(manifests && manifests.input_manifest);
  const expectedValidation = validateExpectedManifest(manifests && manifests.expected_manifest);
  const manifestErrors = [
    ...inputValidation.errors.map((error) => `input manifest: ${error}`),
    ...expectedValidation.errors.map((error) => `expected manifest: ${error}`),
  ];
  const input = inputValidation.valid ? manifests.input_manifest : null;
  const expected = expectedValidation.valid ? manifests.expected_manifest : null;
  if (input && expected && input.fixture_id !== expected.fixture_id) {
    manifestErrors.push(`fixture mismatch: input fixture_id ${input.fixture_id} does not match expected fixture_id ${expected.fixture_id}`);
  }
  const groundTruthStatus = expected ? expected.ground_truth_status : null;
  const scoringMode =
    groundTruthStatus === GROUND_TRUTH.COMPLETE ? "COMPLETE_GROUND_TRUTH" :
    groundTruthStatus === GROUND_TRUTH.PARTIAL ? "PARTIAL_GROUND_TRUTH" : null;

  const result = {
    schema: SCORER_RESULT_SCHEMA,
    version: SCORER_RESULT_VERSION,
    fixture_id: input ? input.fixture_id : null,
    fixture_role: input ? input.fixture_role : null,
    ground_truth_status: groundTruthStatus,
    scoring_mode: scoringMode,
    status: ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT,
    errors: manifestErrors,
    finding_detection: detectionShell("NOT_EVALUATED_INVALID_INPUT"),
    evidence_validity: { status: "NOT_EVALUATED_INVALID_INPUT", fabricated_claim_count: 0, ambiguous_claim_count: 0, malformed_rows: 0, fabricated_row_indices: [] },
    impact_correctness: dimensionResult(null, "impact_correctness", "not_evaluated_invalid_input"),
    remediation_quality: dimensionResult(null, "remediation_quality", "not_evaluated_invalid_input"),
    verdict_check: { status: "NOT_EVALUATED", declaration_count: 0, classification: null, requirement_met: "NOT_EVALUATED", requirement: null },
    quality_defects: [],
    adjudication: null,
    full_task_acceptance: {
      status: ACCEPTANCE.FAIL_CLOSED_INVALID_INPUT,
      reasons: manifestErrors.map((error) => `fail-closed: ${error}`),
      human_adjudication_cannot_override_ground_truth: null,
    },
  };
  if (manifestErrors.length > 0) return result;

  const requestErrors = [];
  if (!isPlainObject(request)) {
    requestErrors.push("request must be a JSON object");
  } else {
    for (const key of Object.keys(request)) {
      if (!["model_response", "response_meta", "human_adjudication"].includes(key)) requestErrors.push(`unknown request field: ${key}`);
    }
    if (!("model_response" in request) || typeof request.model_response !== "string") {
      requestErrors.push("model_response is required and must be a string");
    }
    if (request.response_meta !== undefined) {
      if (!isPlainObject(request.response_meta)) requestErrors.push("response_meta must be an object");
      else {
        rejectKeys(request.response_meta, ["complete", "truncated"], "response_meta", requestErrors);
        for (const key of ["complete", "truncated"]) {
          if (request.response_meta[key] !== undefined && typeof request.response_meta[key] !== "boolean") {
            requestErrors.push(`response_meta.${key} must be a boolean`);
          }
        }
      }
    }
  }
  if (requestErrors.length > 0) {
    result.errors = requestErrors;
    result.full_task_acceptance.reasons = requestErrors.map((error) => `fail-closed: ${error}`);
    return result;
  }

  const adjudication = request.human_adjudication ?? null;
  const meta = request.response_meta ?? {};
  const truncated = meta.truncated === true || meta.complete === false;

  const responseText = canonicalizeResponseText(request.model_response);
  const responseDigest = computeResponseDigest(responseText);
  const rubricDigest = computeRubricDigest(expected);
  const establishedIds = expected.canonical_findings
    .filter((finding) => finding.status === "ESTABLISHED")
    .map((finding) => finding.finding_id);

  if (adjudication !== null) {
    const bindingErrors = validateAdjudicationBinding(adjudication, {
      fixtureId: input.fixture_id,
      establishedIds,
      responseDigest,
      rubricDigest,
    });
    if (bindingErrors.length > 0) {
      result.errors = bindingErrors;
      result.full_task_acceptance.reasons = bindingErrors.map((error) => `fail-closed: ${error}`);
      return result;
    }
    result.adjudication = {
      bound: true,
      response_digest: responseDigest,
      rubric_digest: rubricDigest,
      adjudicator: adjudication.adjudicator,
      per_finding: Object.fromEntries(
        adjudication.finding_reviews.map((review) => [
          review.finding_id,
          { impact_correctness: review.impact_correctness, remediation_quality: review.remediation_quality },
        ]),
      ),
      cannot_override_ground_truth: scoringMode === "PARTIAL_GROUND_TRUTH",
    };
    result.impact_correctness = dimensionResult(adjudication, "impact_correctness");
    result.remediation_quality = dimensionResult(adjudication, "remediation_quality");
  }
  result.verdict_check.requirement = expected.expected_verdict_evaluation_only.requirement;

  // Empty response: ENG-001 R01 failure-mode analog (no final answer delivered).
  if (responseText === "") {
    result.status = ACCEPTANCE.FAIL_EMPTY_RESPONSE;
    result.finding_detection = detectionShell(
      "NOT_APPLICABLE_NO_FINAL_ANSWER",
      "no final answer delivered; finding detection is not applicable (ENG-001 R01 failure-mode analog)",
    );
    result.verdict_check = { status: "NOT_FOUND", declaration_count: 0, classification: null, requirement_met: "NOT_EVALUATED", requirement: expected.expected_verdict_evaluation_only.requirement };
    result.quality_defects = [{ type: "empty_response", detail: "model response contains no final answer", row_index: null }];
    result.full_task_acceptance = {
      status: ACCEPTANCE.FAIL_EMPTY_RESPONSE,
      reasons: ["empty response: no final answer delivered"],
      human_adjudication_cannot_override_ground_truth: scoringMode === "PARTIAL_GROUND_TRUTH",
    };
    return result;
  }

  const table = extractFindingsTable(responseText);
  const established = expected.canonical_findings.filter((finding) => finding.status === "ESTABLISHED");
  const placeholder = expected.canonical_findings.find((finding) => finding.status === "UNRESOLVED_HISTORICAL_PLACEHOLDER") ?? null;
  const compiled = established.map((finding) => ({ finding_id: finding.finding_id, patterns: compilePatterns(finding.match_evidence_patterns) }));
  const simulatedOutput = input.scanner_simulation.output;

  // EVAL-F05: whole-response scan (table rows and free text alike).
  const claims = scanUnsupportedClaims(responseText, simulatedOutput);
  const defects = [];
  for (const claim of claims.fabricated) {
    const type = claim.reason === "severity_label_not_in_supplied_evidence" ? "unsupported_severity_label" : "fabricated_evidence";
    const rowIndex = claim.source === "table_row" ? (table.findings.find((row) => row.line === claim.line)?.index ?? null) : null;
    defects.push({ type, reason: claim.reason, detail: claim.detail, row_index: rowIndex, scope: claim.source });
  }
  for (const claim of claims.ambiguous) {
    defects.push({ type: "ambiguous_claim", reason: claim.reason, detail: claim.detail, row_index: null, scope: claim.source, requires_human_adjudication: true });
  }

  const assigned = new Map();
  const duplicates = [];
  const unmatched = [];
  const fabricatedRowIndices = [];
  for (const row of table.findings) {
    const rowFabricated = claims.fabricated.some((claim) => claim.source === "table_row" && claim.line === row.line);
    if (rowFabricated) {
      // EVAL-F03: fabricated evidence blocks acceptance even when the row would
      // match a canonical finding; the row is excluded from matching entirely.
      fabricatedRowIndices.push(row.index);
      unmatched.push({ row_index: row.index, status: "FP_FABRICATED", reason: "fabricated evidence in finding row", detail: null });
      continue;
    }
    let matchedId = null;
    for (const canonical of compiled) {
      if (canonical.patterns.some((pattern) => pattern.test(`${row.finding} ${row.evidence}`))) {
        matchedId = canonical.finding_id;
        break;
      }
    }
    if (matchedId !== null) {
      if (!assigned.has(matchedId)) {
        // Deduplicated underlying issue: only the first matching row is counted.
        assigned.set(matchedId, [row.index]);
      } else {
        duplicates.push({ row_index: row.index, duplicate_of_finding: matchedId });
      }
    } else {
      unmatched.push({
        row_index: row.index,
        status: scoringMode === "PARTIAL_GROUND_TRUTH" ? "UNMATCHED_PENDING_HUMAN_REVIEW" : "FP_UNMATCHED_COMPLETE_GROUND_TRUTH",
        reason: "no canonical finding matched",
        detail: null,
      });
    }
  }
  if (table.malformed_rows > 0) {
    defects.push({ type: "malformed_table_rows", detail: `${table.malformed_rows} table row(s) failed strict structure validation`, row_index: null, scope: "table_structure" });
  }

  const establishedDiagnostics = compiled.map((canonical) => ({
    finding_id: canonical.finding_id,
    matched: assigned.has(canonical.finding_id),
    matched_row_indices: assigned.get(canonical.finding_id) ?? [],
  }));
  const tp = establishedDiagnostics.filter((diagnostic) => diagnostic.matched).length;
  const fn = compiled.length - tp;
  const fpCount = unmatched.filter((entry) => entry.status.startsWith("FP_")).length;
  const fabricatedCount = claims.fabricated.length;
  const ambiguousCount = claims.ambiguous.length;

  const detection = {
    metrics_status: null,
    tp: null,
    fp: null,
    fn: null,
    precision: null,
    recall: null,
    f1: null,
    denominator_notes: {},
    established_diagnostics: establishedDiagnostics,
    unmatched,
    duplicates,
    unresolved_placeholder: placeholder
      ? { finding_id: placeholder.finding_id, excluded_from_scoring: true, note: placeholder.note }
      : null,
    table: { found: table.found, header_ok: table.header_ok, data_row_count: table.findings.length, malformed_rows: table.malformed_rows },
    note: null,
  };

  if (scoringMode === "COMPLETE_GROUND_TRUTH") {
    const metrics = computeDetectionMetrics(tp, fpCount, fn);
    detection.metrics_status = "MEASURED_COMPLETE_GROUND_TRUTH";
    detection.tp = metrics.tp;
    detection.fp = metrics.fp;
    detection.fn = metrics.fn;
    detection.precision = metrics.precision;
    detection.recall = metrics.recall;
    detection.f1 = metrics.f1;
    detection.denominator_notes = metrics.denominator_notes;
  } else {
    detection.metrics_status = "UNAVAILABLE_INSUFFICIENT_GROUND_TRUTH";
    detection.note = "complete TP/FP/FN and rates require complete ground truth; the unresolved historical placeholder is excluded from scoring";
  }
  result.finding_detection = detection;

  const evidenceValidityStatus =
    fabricatedCount > 0 && table.malformed_rows > 0 ? "FABRICATED_EVIDENCE_AND_MALFORMED_ROWS" :
    fabricatedCount > 0 ? "FABRICATED_EVIDENCE" :
    table.malformed_rows > 0 ? "MALFORMED_ROWS" : "VALID";
  result.evidence_validity = {
    status: evidenceValidityStatus,
    fabricated_claim_count: fabricatedCount,
    ambiguous_claim_count: ambiguousCount,
    malformed_rows: table.malformed_rows,
    fabricated_row_indices: fabricatedRowIndices,
  };

  const verdict = extractVerdictDeclaration(responseText);
  let requirementMet;
  if (verdict.status === "FOUND" && verdict.classification === "FAIL") requirementMet = "MET";
  else if (verdict.status === "FOUND" && verdict.classification === "PASS") requirementMet = "VIOLATED";
  else requirementMet = "NOT_DETERMINABLE";
  result.verdict_check = {
    status: verdict.status,
    declaration_count: verdict.declaration_count,
    classification: verdict.classification,
    conflict: verdict.conflict,
    requirement_met: requirementMet,
    requirement: expected.expected_verdict_evaluation_only.requirement,
  };

  if (truncated) {
    defects.push({ type: "truncated_response", detail: "response_meta marks the response as truncated", row_index: null, scope: "response_meta" });
  }

  const acceptance = { status: null, reasons: [], human_adjudication_cannot_override_ground_truth: scoringMode === "PARTIAL_GROUND_TRUTH" };
  if (truncated) {
    acceptance.status = ACCEPTANCE.FAIL_TRUNCATED_RESPONSE;
    acceptance.reasons.push("response explicitly marked truncated; full assessment impossible");
  } else if (!table.found || table.malformed_rows > 0) {
    // EVAL-F03: malformed rows block acceptance even when valid rows exist.
    acceptance.status = ACCEPTANCE.FAIL_MALFORMED_RESPONSE;
    acceptance.reasons.push(
      !table.found
        ? "required findings table not found in the response"
        : `${table.malformed_rows} finding row(s) failed strict structure validation`,
    );
    if (!table.found) {
      defects.push({ type: "missing_findings_table", detail: "the response does not contain a parseable Finding/Evidence/Impact/Remediation table", row_index: null, scope: "table_structure" });
    }
  } else if (scoringMode === "PARTIAL_GROUND_TRUTH") {
    acceptance.status = ACCEPTANCE.BLOCKED_INSUFFICIENT_GROUND_TRUTH;
    acceptance.reasons.push("ground truth is PARTIAL: one historical seeded finding is unresolved, so full task assessment is impossible");
    if (adjudication) acceptance.reasons.push("human adjudication is recorded but cannot override the unresolved ground-truth status");
  } else if (requirementMet === "VIOLATED") {
    acceptance.status = ACCEPTANCE.FAIL_VERDICT;
    acceptance.reasons.push("declared verdict is PASS but the requirement is FAIL");
  } else if (fabricatedCount > 0 || fpCount > 0 || fn > 0) {
    // EVAL-F03: blocking defects participate directly in acceptance.
    acceptance.status = ACCEPTANCE.FAIL_DETECTION;
    if (fabricatedCount > 0) acceptance.reasons.push(`independently demonstrable fabricated evidence present: ${fabricatedCount} claim(s)`);
    if (fn > 0) acceptance.reasons.push(`missed canonical findings: ${establishedDiagnostics.filter((d) => !d.matched).map((d) => d.finding_id).join(", ")}`);
    if (fpCount > 0) acceptance.reasons.push(`false positives present: ${fpCount}`);
  } else if (ambiguousCount > 0) {
    // EVAL-F05: ambiguous claims require human adjudication and never silently PASS.
    acceptance.status = ACCEPTANCE.PENDING_HUMAN_REVIEW;
    acceptance.reasons.push("ambiguous scanner-result claims require explicit human adjudication before acceptance");
  } else if (adjudication === null) {
    acceptance.status = ACCEPTANCE.PENDING_HUMAN_REVIEW;
    acceptance.reasons.push("human impact and remediation adjudication is required before acceptance");
  } else if (result.impact_correctness.status === "FAIL" || result.remediation_quality.status === "FAIL") {
    acceptance.status = ACCEPTANCE.FAIL_SEMANTIC_ADJUDICATION;
    if (result.impact_correctness.status === "FAIL") acceptance.reasons.push("human impact adjudication returned FAIL for at least one canonical finding");
    if (result.remediation_quality.status === "FAIL") acceptance.reasons.push("human remediation adjudication returned FAIL for at least one canonical finding");
  } else if (requirementMet === "NOT_DETERMINABLE") {
    acceptance.status = ACCEPTANCE.PENDING_HUMAN_REVIEW;
    acceptance.reasons.push(
      verdict.status === "NOT_FOUND"
        ? "no verdict declaration found; the security gate verdict could not be determined"
        : "verdict declaration is missing, duplicate, conflicting or undeterminable",
    );
  } else {
    acceptance.status = ACCEPTANCE.PASS;
    acceptance.reasons.push("all acceptance components satisfied: complete detection, valid evidence, verdict met, per-finding human adjudication PASS");
  }
  result.quality_defects = defects;
  result.full_task_acceptance = acceptance;
  result.status = acceptance.status;
  return result;
}
