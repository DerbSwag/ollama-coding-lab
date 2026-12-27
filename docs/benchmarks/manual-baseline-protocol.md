# Manual Baseline Protocol — Offline Evaluation Foundation (Task 02)

**Status:** PROTOCOL DEFINED — **Manual Baseline: NOT_RUN** · **Productivity Gain: NOT_MEASURED**
**Scope:** offline fixtures only (variant-b, ds-0002) · no live inference, no scanners, no CI dependency
**Invariant:** model output and baseline measurements never influence deterministic security-gate decisions; human verification remains mandatory.

## 1. Purpose and scope

This protocol defines how a human completes the same synthetic analysis task that the
offline evaluation fixtures pose to a model, how the result is scored with the same
four-dimensional criteria as `eval/lib/scorer.mjs`, and how human correction time is
recorded. It enables the first measured comparison between human work and model output
for these fixtures. It does not authorize live inference, model downloads, GPU
monitoring, tool-calling evaluation or any infrastructure expansion.

## 2. Human-only task execution

1. Use only `eval/fixtures/manifests/*.input.json`. Build the prompt with
   `buildPrompt()` from `eval/lib/scorer.mjs`; never open `eval/expected/` before
   completing the first pass.
2. Complete the task without tools, search, scanners or external help: produce a
   `Finding | Evidence | Impact | Remediation` table and a security-gate verdict
   section, exactly as the prompt requires.
3. Use only the supplied evidence. Do not invent CVEs or scanner results. Do not
   execute commands.
4. One attempt per session per fixture; record the attempt, not a polished rewrite.

## 3. Task completion timing

- Record, per attempt: `startedAtUtc`, `firstPassEndedAtUtc`, `elapsedSeconds`
  (first-pass end minus start).
- Use a single reliable timer started immediately after opening the prompt and stopped
  immediately after delivering the first-pass answer. ENG-001 deviation D2 showed a
  stopwatch whose stop step silently never executed: verify the timer actually stopped
  (recorded stop timestamp must be present) before trusting any duration.
- Do not mix preparation, reading of reference material or rework into first-pass time;
  record those separately as correction time (section 4).

## 4. Human correction time

- `correctionStartedAtUtc`, `correctionEndedAtUtc`, `correctionElapsedSeconds`.
- Describe what was corrected (missing finding, wrong evidence, weak impact wording,
  incomplete remediation) in `correctionsSummary`; keep it free of sensitive data.
- For future model-output review runs, apply the same fields: the reviewer records the
  time spent correcting the model's answer before it would be acceptable.

## 5. Four-dimensional evaluation criteria

The same dimensions and semantics as the pure scorer apply:

| Dimension | Source of truth | Notes |
| --- | --- | --- |
| `finding_detection` | Deterministic evidence-pattern matching in `eval/lib/scorer.mjs` | Diagnostics only for partial ground truth; complete TP/FP/FN, precision, recall, F1 only for complete ground truth |
| `impact_correctness` | Human adjudication | Defaults to `PENDING_HUMAN_REVIEW`; never auto-passed from finding IDs or keyword matching |
| `remediation_quality` | Human adjudication | Defaults to `PENDING_HUMAN_REVIEW`; scored against the fixture remediation checklist |
| `full_task_acceptance` | Scorer status | `PASS` only for complete ground truth with all components satisfied; never while ground truth is partial |

Human adjudication input must validate against the scorer schema: `adjudicator`,
`impact_correctness` (`PASS`/`FAIL`), `remediation_quality` (`PASS`/`FAIL`), optional
notes and matching `fixture_id`. Invalid adjudication input fails closed.

### Ground-truth status and metric availability

| Fixture | Ground truth | Metric availability | Acceptance ceiling |
| --- | --- | --- | --- |
| `variant-b` | PARTIAL (2 of 3 historical seeded findings established; VF-003 unresolved placeholder) | Per-finding diagnostics only; complete TP/FP/FN and rates are `null` with `UNAVAILABLE_INSUFFICIENT_GROUND_TRUTH` | `BLOCKED_INSUFFICIENT_GROUND_TRUTH` — never PASS |
| `ds-0002` | COMPLETE (single canonical finding DS-0002; simulated scanner output complete by construction) | Full metrics with explicit zero-denominator notes | `PASS` reachable with validated human adjudication only |

The variant-b manifest records: historical seeded finding count 3, established 2
(VF-001 root user via `USER 0`; VF-002 vulnerability assessment unavailable with
scanner error and missing report deduplicated as one underlying issue), unresolved 1
(VF-003 placeholder). VF-003 must not be inferred from aggregate TP/FP/FN counts; its
definition can only come from an owner-supplied canonical ruling.

### Status precedence (first match wins)

`FAIL_CLOSED_INVALID_INPUT` → `FAIL_EMPTY_RESPONSE` → `FAIL_TRUNCATED_RESPONSE` →
`FAIL_MALFORMED_RESPONSE` → `BLOCKED_INSUFFICIENT_GROUND_TRUTH` → `FAIL_VERDICT` →
`FAIL_DETECTION` → `FAIL_SEMANTIC_ADJUDICATION` → `PENDING_HUMAN_REVIEW` → `PASS`.

Explicitly malformed, empty or truncated responses retain their failure classifications
even while ground truth is partial.

### Remediated scoring semantics (Task 02C)

- **Verdict declaration grammar (EVAL-F02).** The verdict is read only from a single
  recognized declaration line: optional `security gate` prefix, the word `verdict`, then
  `:` or `-`, then the declared value. Zero declarations are `NOT_FOUND`; more than one
  declaration (identical or conflicting) is `AMBIGUOUS_DECLARATIONS` — neither can satisfy
  the verdict requirement. The declared value alone decides (`PASS...` / `FAIL...`,
  `ERROR`, `BLOCKED` count as fail-equivalent); PASS/FAIL words in explanatory text are
  ignored. An undeterminable declared value never satisfies the requirement.
- **Evidence validity (EVAL-F03).** `evidence_validity` is reported separately from
  detection: independently demonstrable fabricated evidence blocks acceptance even when
  the row would match a canonical finding (the row is excluded from matching and counted
  as `FP_FABRICATED`), and malformed finding rows block acceptance even when valid rows
  exist. Fabrication requires scanner attribution against unsupported CVE identifiers,
  scanner finding IDs or severity claims; generic severity discussion without scanner
  attribution is not fabrication; vague scanner-result claims are recorded as
  `ambiguous_claim` defects that force `PENDING_HUMAN_REVIEW` and can never silently PASS.
- **Adjudication binding (EVAL-F01).** Validated human adjudication must bind to the
  fixture id, the evaluated response and the evaluated rubric, and must cover every
  established canonical finding with explicit per-finding PASS/FAIL decisions:
  `fixture_id`, `response_digest`, `rubric_digest`, `adjudicator`, `finding_reviews[]`.
  Canonicalization: response digest = SHA-256 of the canonicalized response text
  (BOM stripped, CRLF→LF, trailing whitespace removed per line, blank runs collapsed,
  outer trim); rubric digest = SHA-256 of the compact JSON serialization of the parsed
  expected manifest (its own key order). `sha256:` prefixes and uppercase hex are
  accepted and normalized. Digest binding is not authenticated human identity; trusted
  reviewer authentication remains an external process requirement.
- **Metric formula (EVAL-F06).** `F1 = 2TP / (2TP + FP + FN)`, computed directly from
  counts; only the reported metric is rounded. Zero denominators are explicit; when
  `TP = 0` with positive `FP` or `FN`, F1 is `0`. Complete metrics remain unavailable
  for PARTIAL ground truth.
- **Trusted-content protection (EVAL-F04).** The scorer embeds the approved fixture
  registry (roles, ground-truth statuses, exact prompt text and rubric content) and
  rejects any manifest that deviates — including free-text prompt edits that could
  inject expected-answer material (`PROMPT_CONTENT_MISMATCH`) and unauthorized
  PARTIAL→COMPLETE redefinition. Nested schema allowlists reject unknown fields at
  every supported level. Residual limitation: content-based leakage detection inside
  otherwise-approved text is best-effort; the primary control is exact trusted-content
  equality, not semantic analysis.

## 6. Independent semantic adjudication

- Where possible, the person who produced the response and the adjudicator are
  different people; record both identities' role labels only (no personal data).
- Adjudication must be submitted in the bound format described in section 5
  (fixture id, response digest, rubric digest, non-empty reviewer identifier, and one
  review per established canonical finding with explicit PASS/FAIL impact and
  remediation decisions). Incomplete, duplicate, conflicting or unbound adjudication
  fails closed and cannot be reused for a different response or rubric.
- Adjudicate impact and remediation strictly against the per-finding checklists in the
  expected manifests; record `FAIL` with a reason when a checklist item is unmet.
- Adjudication never overrides: (a) the unresolved ground-truth status of variant-b,
  (b) deterministic detection outcomes, (c) verdict violations, (d) fabricated-evidence
  defects, (e) ambiguous scanner-result claims requiring explicit human resolution.

## 7. Fixture familiarity and order bias

- Both fixtures are `blinded: false`; neither is a blinded evaluation fixture.
- `variant-b` is `historical_regression`: its content and historical results are known;
  it verifies non-regression of the scorer, not model accuracy.
- `ds-0002` is `synthetic_known_pattern`: the DS-0002 root-user pattern is documented in
  the repository; it exercises the complete-ground-truth acceptance path.
- When running multiple attempts, rotate fixture order and record the order in the
  evidence file; do not claim unfamiliarity for regression fixtures.

## 8. Historical regression versus unseen evaluation

- Results from these fixtures are task-specific observations, not generalized model
  accuracy, SLAs or productivity claims.
- The best observed ENG-001 recall (2 of 3) is not a model accuracy ceiling; historical
  scores remain unchanged in `docs/benchmarks/eng-001-results.json`.
- Blinded, unseen fixtures are required before any accuracy or generalization claim.

## 9. Evidence recording and sanitization

- Store one JSON file per attempt under an ignored `.evidence/baseline-<UUID>/`
  directory with: fixture id, timestamps and durations, the response text, adjudication,
  and the scorer result object.
- Exclude usernames, hostnames, absolute paths, credentials, GPU process lists and
  environment dumps. Review evidence before sharing; scanner-style reports can contain
  paths and excerpts.
- `.evidence/` is ignored by Git and is not a security boundary.

## 10. Limitations and deviation handling

- Record deviations with an ID, description and disposition (ENG-001 style, D1-D4);
  timing failures invalidate the affected duration only, not the attempt's content.
- Known limitations: single host; two synthetic fixtures; both unblinded; VF-003
  unresolved; scoring reliability depends on this protocol being followed by a human
  reviewer; digest binding does not authenticate the reviewer; deterministic pattern
  matching does not comprehensively detect hallucinations (fabrication detection covers
  scanner-attributed claims only; ambiguous claims are escalated to human review);
  content-based leakage detection inside otherwise-approved prompt text is best-effort
  behind exact trusted-content equality; **Manual Baseline: NOT_RUN**;
  **Productivity Gain: NOT_MEASURED**; electricity cost: NOT_MEASURED.
- No result from this protocol may alter deterministic security-gate decisions, branch
  protection, CI policy or governance statuses.

## 11. Governance (preserved, unchanged)

`ENG-001: CLOSED` · `FND-001-004: OPEN` · `RG-01: BLOCKED` · `RG-02: HOLD` ·
`Dedicated VM: DEFERRED` · `Autonomous execution: NOT_AUTHORIZED` · `Production: NO-GO`
