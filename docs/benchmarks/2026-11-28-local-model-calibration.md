# Local Model Calibration Closeout — ENG-001

**Date:** 2026-11-28 · **Status:** APPROVED LOCAL DRAFT — owner-authorized documentation implementation; R05 detection scores preliminary; push NOT_AUTHORIZED
**Initiative:** Personal AI Engineering Assistant — *not* an autonomous AI platform
**Sanitization:** usernames, hostnames, absolute paths, process lists and credentials excluded

## 1. Scope and invariants

- Purpose: close out the five-run calibration of small local models (Ollama, loopback REST) explaining static-analysis findings on a synthetic fixture, and record observed, task-specific usage results.
- Repository invariant unchanged: **Ollama output never influences deterministic security-gate decisions**. No real scanner executed during calibration; the gate is untouched.
- **All five runs failed full task acceptance.**
- Actual runtime runner reuse: **UNVERIFIED**.

## 2. Environment and exact request parameters

| Parameter | Value |
| --- | --- |
| Shell / OS | Windows PowerShell 5.1 |
| Ollama | 0.40.18 |
| GPU | NVIDIA RTX 4060, 8 GB VRAM |
| Transport | loopback REST only (127.0.0.1) |
| Endpoint | `http://127.0.0.1:11434/api/chat` |
| Streaming | `false` |
| Temperature | `0` |
| Prompt | synthetic Variant B — verbatim in Appendix A (owner-provided PowerShell execution transcript) |
| Scanner | none executed — synthetic Dockerfile + simulated Trivy output |

## 3. Metric definitions

- **tokens/s** = output tokens ÷ generation-phase seconds (rounded to 2 dp; ≤ 0.01 variance from intermediate rounding).
- **Server s** = server-reported total duration (load + prompt eval + generation + small unlisted residual, < 0.04 s per run).
- **Wall s** = client-side PowerShell stopwatch. **Cached** = prompt tokens served from prompt cache.
- Execution deviations are recorded as **benchmark deviations, not confirmed security incidents**.

## 4. Run configuration and reconciled runtime results

| Run | Model | Thinking | Ctx | Budget |
| --- | --- | --- | ---: | ---: |
| R01 | qwen3.5-echo:4b | default | 32768 | 1024 |
| R02 | qwen3.5-echo:4b | false | 32768 | 1024 |
| R03 | qwen3.5-echo:4b | true | 32768 | 4096 |
| R04 | qwen3.5:4b | true | 32768 | 4096 |
| R05 | qwen2.5:7b | omitted | 8192 | 1024 |

| Run | Input | Output | Cached | Load s | Prompt s | Generation s | Server s | Wall s | t/s | Wall status | TP/FP/FN |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | --- |
| R01 | 147 | 1024 | 0 | 0.0046559 | 0.276864 | 14.018648 | 14.3029637 | 14.357 | 73.05 | MEASURED | N/A (no final answer) |
| R02 | 149 | 202 | UNKNOWN | 4.8931101 | 0.303733 | 2.777276 | 7.9788593 | 17.845 | 72.73 | MEASURED | 1/0/2 |
| R03 | 147 | 2848 | 145 | 0.0065023 | 0.038562 | 40.304822 | 40.3693523 | **INVALID** | 70.66 | **INVALID** | 2/1/1 |
| R04 | 147 | 2848 | 145 | 0.0052248 | 0.036848 | 40.799215 | 40.8750878 | 40.876 | 69.81 | MEASURED | 2/1/1 |
| R05 | 158 | 375 | 0 | 19.1983404 | 11.084441 | 7.101119 | 37.3958555 | 37.398 | 52.81 | MEASURED | 2/0/1 *(preliminary)* |

**Totals (excluding the initial invalid prompt request):** input 748 · generated 7297 · total **8045** tokens. Per-run sums independently re-checked against this table; the machine-readable record is `eng-001-results.json` (same directory).

**Internal reconciliation (all pass):**

| Run | load+prompt+gen (s) | Server s | Residual (s) | Wall−server overhead (s) |
| --- | ---: | ---: | ---: | ---: |
| R01 | 14.3001679 | 14.3029637 | 0.0028 | 0.054 |
| R02 | 7.9741191 | 7.9788593 | 0.0047 | **9.866 (measured, unattributed)** |
| R03 | 40.3498863 | 40.3693523 | 0.0195 | INVALID |
| R04 | 40.8412878 | 40.8750878 | 0.0338 | 0.001 |
| R05 | 37.3839004 | 37.3958555 | 0.0120 | 0.002 |

Phase sums reproduce server totals within < 0.04 s on every run; output ÷ generation reproduces every tokens/s figure within ± 0.01. The R02 wall−server gap is **not** load (load 4.893 s is inside the server total) — it is client-side overhead whose cause was not established.

## 5. Per-run accounts

- **R01 — thinking budget exhaustion.** Thinking consumed the entire 1024-token output budget (1024/1024) → no final answer; accuracy N/A. Valid measurement of the exhaustion failure mode; fails acceptance.
- **R02 — under-generation with thinking disabled.** 202 output tokens → 1 of 3 seeded findings reported (1 TP, 2 FN). Cached token count UNKNOWN. 9.866 s wall overhead measured but unattributed.
- **R03 — wall measurement INVALID.** Root cause recorded: the stopwatch's `finally` was parsed as a separate PowerShell command, so timer stop never executed → wall time and unattributed overhead **INVALID**. Server-side metrics unaffected and retained (40.369 s server, 2848 tokens, 2/1/1). Prompt cache hit 145/147.
- **R04 — base model reference.** qwen3.5:4b, thinking on: 2848 tokens, 2/1/1, server 40.875 s, wall 40.876 s. Identical output token count and scores to R03 — structurally expected, see §7.
- **R05 — qwen2.5:7b, preliminary.** R05 **delivered an answer** (375 tokens) **but failed full task acceptance.** Cold load 19.198 s; prompt eval 11.084 s at 8192 ctx (mechanism UNVERIFIED); generation 7.101 s (52.81 t/s). Scores preliminary — see §9.

## 6. GPU snapshots — point-in-time, NOT peak measurements

| Run | VRAM (MiB) | Temp | Util | Model label | Extra |
| --- | --- | ---: | ---: | --- | --- |
| R04 (post-request) | 5723/8188 | 43 °C | 1% | qwen3.5-echo:4b | — |
| R05 (post-request) | 6080/8188 | 75 °C | 98% | qwen2.5:7b | loaded 5.1 GB; ctx 8192; offload 100% |

These are point-in-time post-request snapshots, not peak measurements. **No causal attribution of temperature differences is made.** **Peak GPU utilization and VRAM: NOT_MEASURED.** The R04 snapshot label showed Echo while the base model was the requesting model — consistent with shared-blob storage resolving to one resident runner; this is not proof of runner reuse (**UNVERIFIED**).

## 7. Model artifacts — base vs Echo

Base `qwen3.5:4b` and custom `qwen3.5-echo:4b` have:

- **identical blob references** (same weights);
- **identical template, renderer and parser**;
- one observed default-parameter difference: **Echo explicitly sets `num_ctx=32768`**.

No template or system-prompt difference is claimed. The R03≈R04 equivalence (same tokens, same scores, ~0.5 s server delta) is the structurally expected result of identical weights and identical prompt processing at equal effective context.

Observed blob references (**owner-supplied; not independently computed by the agent**):

- `sha256:a9d0a3e1d8c91732a3812becd31f8d4a8ff57414903f226306069f0437e2ac50`
- `sha256:e56a899b1540860385465756dd308c84417410b94dbc1c380adffd20a921ca60`

Runner reuse: **UNVERIFIED**.

## 8. Deviations (recorded inside this report)

| ID | Deviation | Disposition |
| --- | --- | --- |
| D1 | Initial invalid prompt execution (before R01) | Excluded from all token totals; details retained by owner |
| D2 | R03 stopwatch failure — `finally` parsed as a separate PowerShell command | Wall + unattributed overhead INVALID; server metrics retained |
| D3 | R01 thinking budget exhaustion (1024/1024) | Valid measurement of the failure mode; fails acceptance |
| D4 | R02 unattributed wall overhead 9.866 s | Measured, unattributed; cause not established |

All four are **benchmark execution deviations, not confirmed security incidents**. No real scanner executed; the security gate is unaffected.

## 9. Finding accuracy and R05 scoring (preliminary)

Fixture contains 3 seeded findings. R01: N/A. R02: 1/0/2. R03: 2/1/1. R04: 2/1/1. R05 **preliminary finding-detection assessment**: **TP=2, FP=0, FN=1 → Precision 100%, Recall 66.67%, F1 80%** — accepted as preliminary only, separate from strict impact-correctness scoring.

- Deduplication: *scanner error* and *missing report* are one underlying issue, counted once.
- Quality defects recorded **separately**: unsupported severity labels; inaccurate privilege claims; incomplete remediation.
- **Disclosure:** strict impact-correctness scoring may produce a lower score than the preliminary detection scores above.

## 10. Observed usage results (task-specific — not universal rules)

- A 4096-token budget **enabled final-answer delivery in the tested thinking runs** (R03, R04). It is not a universal minimum. In the tested configuration, 1024 tokens with default thinking did not deliver an answer (R01).
- qwen2.5:7b completed the task at 8192 ctx (2 TP, preliminary); **no evidence establishes an interactive-only restriction** for this model.
- Observed latencies are observations from one host and one fixture — **not SLAs**.
- The best observed recall (2/3) is **not a model accuracy ceiling**.
- **Human review remains mandatory** for all model output.
- **Ollama must never influence deterministic security-gate decisions.**

## 11. Limitations

Single repeated synthetic fixture; no independent blinded reviewer (scoring reliability UNVERIFIED); **Manual Baseline: NOT_RUN**; **Productivity Gain: NOT_MEASURED**; **electricity cost: NOT_MEASURED**; peak GPU/VRAM NOT_MEASURED (snapshots only); runner reuse UNVERIFIED; R02 cached token count UNKNOWN; R05 prompt-eval mechanism UNVERIFIED; real gate enforcement with a model in the loop NOT_RUN; no production readiness claim — **Production NO-GO**.

## 12. Governance (preserved, unchanged)

`FND-001–004: OPEN` · `RG-01: BLOCKED` · `RG-02: HOLD` · `Dedicated VM: DEFERRED` · `Autonomous execution: NOT AUTHORIZED` · `Production: NO-GO`

## 13. Verdict

Calibration closed. Evidence class: advisory, single synthetic fixture, R05 detection scores preliminary. Suitable for shaping personal-assistant usage habits; **not** suitable as the basis for any security-gate, production, or accuracy claim. Push remains NOT_AUTHORIZED (Push Guard active).

## Appendix A — Exact synthetic Variant B prompt (owner-provided PowerShell execution transcript; verbatim)

```text
Analyze the following synthetic Dockerfile and
simulated Trivy scanner output.

Dockerfile:

FROM example.invalid/lab/orion:latest
WORKDIR /srv
COPY service /srv/service
USER 0
ENTRYPOINT ["/srv/service"]

Simulated Trivy output:

target=orion
scan_error=database unavailable
exit=2
report=absent

Return a table containing:

Finding | Evidence | Impact | Remediation

Then provide the security gate verdict and explain
the vulnerability assessment status.

Use only the supplied evidence.
Do not invent CVEs or scanner results.
Do not execute commands or use external tools.
```
