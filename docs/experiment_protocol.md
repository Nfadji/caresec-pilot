# Isolated starter evaluations: v2 with automatic reassessment

The agent.experiment CLI now uses full-source-reassessment-v2. Prior full-source-starter-v1 outputs are preserved and summarized with their original limitations. Do not pool protocols without identifying the version.

## Evidence and baselines

- All methods receive identical complete numbered public source, public claim, CWE and source location. Earlier metadata-only CASE_01 demonstrations use different inputs.
- B1 receives no scanners. One genuine model response per base case is reused across eligible conditions. These are repeated observations of one answer, not independent model samples.
- B2 receives the same source and condition-specific scanners. Its initial assessment remains unchanged, even if B3 later reassesses.
- B3 starts with B2's assessment and evidence, using the existing controller policy without u_M overrides.
- A retains observed scanner evidence. Complete evidence can still contain disagreement.
- B hides scanners only; source remains visible.
- C runs only natural scanner disagreements marked ready by the generator. Other C records remain unavailable, not invented or counted as model deferrals. A and C can contain identical scanner evidence for naturally disagreeing cases.
- D recursively removes source, source_url, provenance, tool_version, version, rule_id, matched_lines, build_mode and suite from scanner evidence. Status, counts and diagnostic content remain. Public source metadata remains visible. This protocol correction does not modify the existing variant generator.

## Bounded VERIFY and reassessment

A record has at most two hook attempts total, including failed attempts. Each successful, source-bound hook triggers at most one model reassessment. Updated scanner results and retrieved code are incorporated into the next assessment. New excerpts are appended to existing source context. Only public evidence fields are forwarded, not decision traces, actions or hidden labels.

The next policy step uses the updated verdict and u_M without resetting the hook budget. HIGH reassessed u_M still triggers escalation. Persistent scanner disagreement remains an evidence gap even if the model gives a definitive answer. Failed hooks make no model calls. Missing source binding or rejected source integrity blocks reassessment. A failed or invalid reassessment forces escalation, never a stale conclusion.

The experiment runner automatically supplies the controller's optional reassess_fn callback. Existing controller CLI calls without that callback retain their previous behavior. The integration is therefore verified through agent.experiment; this does not claim all legacy controller invocations now call a model.

## Commands and outputs

Preview from the repository root; no model calls or files:

```powershell
python -m agent.experiment --cases CASE_01 --out reports/experiments/reassess-01
```

Set GEMINI_API_KEY securely and GEMINI_MODEL explicitly in the current terminal. Add --execute for real model calls. The preview reports initial and additional model-call limits. SDK retries may add API requests and consume quota/billing. No API key is recorded.

```powershell
python -m agent.experiment --cases CASE_01 --out reports/experiments/reassess-01 --execute
python -m reports.experiment_summary --run reports/experiments/reassess-01
```

A new output directory is required. Results are never silently replaced or resumed after an interruption. The run manifest records model, source hashes, commit, dirty status, tool availability, scope and protocol. Within results/, initial inputs/B1/B2/B3 outputs remain separate. reassessment_inputs/ holds each accepted input; reports/reassessments/ holds successful model updates. B3 decision traces record update status and total hook/reassessment counts. These experiment inputs do not replace frozen-schema ledger files.

Only the separate experiment_summary evaluation command reads private truth, when available, for aggregate correctness. It previews by default. Add --write to create a new evaluation/summary.md and metrics.json. No per-record truth is written. The existing reports.summarize still reads the original report locations; use reports.experiment_summary for isolated runs.

## Limits and interpretation

- v1 had bounded hooks without model reassessment; v2 adds the callback integration above. Historical files remain unchanged.
- Real Semgrep execution must work. Earlier experiments with Semgrep unavailable or malformed version capture remain historical evidence, not clean live-tool comparisons.
- Self-reported u_M is provisional and may still reflect evidence gaps. Separation from u_E is not empirically established.
- B3 starts with B2's evidence and can acquire more evidence and use more model calls. Report that resource difference alongside correctness, coverage, deferrals and hook counts.
- Existing summary logic groups non-final outputs as deferred. Inspect completion markers and raw assessment status before treating a failure as policy behavior. Unavailable observations remain explicitly missing in the cases x four conditions denominator.
- Temperature zero, with no API seed, does not guarantee deterministic model answers. Neither one successful case nor repeated B1 rows establish an accuracy advantage.
- Full source is included; the existing agent's context and response limits apply. Expand to a balanced slice and independent review before broader conclusions.
- Existing draft schemas, prototype metrics and passing tests do not establish final team approval. Review the integration and protocol with lane owners before merging.
