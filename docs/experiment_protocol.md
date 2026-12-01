# Isolated starter evaluation: full-source-starter-v1

This adds a new experimental protocol alongside the existing demonstrations. It does not replace their evidence, results, schemas, or CLIs.

## Evidence and comparisons

- All methods receive the same complete numbered public source, public claim, CWE and source location. This differs from the earlier metadata-only CASE_01_B demonstration. Do not pool the protocols.
- B1 receives no scanner evidence. One genuine model call is made per base case; the response is reused for eligible A/B/C/D observations. Those rows are repeated observations of the same answer, not independent model samples.
- B2 receives the source plus the scanners permitted by the condition; its initial verdict is the baseline result.
- B3 starts with exactly B2's assessment and evidence, then runs the existing controller with at most two read-only hook attempts. No u_M override is supplied.
- A preserves scanner evidence. B masks scanners only, leaving source visible. C uses only naturally disagreeing scanner results marked ready by the existing generator. Other C observations stay unavailable, not fabricated or counted as model deferrals.
- D recursively removes scanner source, source_url, provenance, tool_version, version, rule_id, matched_lines, build_mode and suite. It retains status, finding counts and diagnostic content. Public source metadata remains visible. This is an explicit protocol-level correction to the existing generator's incomplete provenance removal; the generator itself is unchanged.
- Source hashes must match both the public manifest and stored scan, allowing only the repository's existing LF/CRLF conversion. Source snapshots live under experiment inputs/, not the frozen Evidence Ledger.

## Execution

From the repository root, preview without API calls or new files:

```powershell
python -m agent.experiment --cases CASE_01 --out reports/experiments/starter-01
```

Set GEMINI_API_KEY securely in the current terminal, and set GEMINI_MODEL explicitly. To execute the same plan, add --execute. It makes real API calls and may use your project quota/billing. SDK retries may add requests. No API key is recorded. A new output directory is mandatory; interrupted runs remain partial and are never silently overwritten or resumed.

```powershell
python -m agent.experiment --cases CASE_01 --out reports/experiments/starter-01 --execute
python -m reports.experiment_summary --run reports/experiments/starter-01
```

The summary command previews only by default. It reads private truth locally for aggregate correctness when available; the agent runner never reads truth. Add --write to create evaluation/summary.md and metrics.json in the new experiment directory. It writes no per-case truth file. Standard reports.summarize still reads the original locations; use reports.experiment_summary for this isolated experiment.

## Limitations and completion criteria

- Automatic model reassessment after VERIFY is NOT implemented. The controller keeps its initial model signals. The current experiment must not be described as the completed retrieve-and-reassess system.
- Missing Semgrep can cause failed verification and escalation. A passed unit suite does not establish live scanner availability.
- Self-reported u_M is provisional and can still reflect evidence gaps; separation from u_E is not empirically validated.
- The existing summarizer groups non-final outputs as deferred, including some execution failures. Inspect raw assessment status and completion markers before interpreting deferrals as policy behavior.
- Unavailable conditions remain missing in the selected cases x four conditions denominator, with an explicit count. Missing and deferred are different.
- Temperature is zero and no API seed is supplied. Repeatability is documented, not deterministic. Record model, commit, dirty status, source hashes, tool availability, inputs, outputs, hook traces and time in each run.
- Full source is included; context size and response limits remain those of the existing agent. Select a small balanced slice before larger runs. A single-case result cannot establish comparative performance.
- Existing draft schemas and the 111 passing tests do not establish final team approval of schema/protocol changes. Review the protocol with the lane owners before merging.
- Complete the automated reassessment loop, live scanner verification, balanced baseline evaluation, and independent review before claiming all final deliverables complete.
