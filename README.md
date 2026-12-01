# CARE-Sec Four-Week Pilot (caresec-pilot)

Prototype pipeline evaluating Confidence-Aware Reasoning and Escalation (PROCEED / VERIFY / ESCALATE) across 20 curated Java cases (CWE-89 SQL Injection and CWE-22 Path Traversal).

## Ownership Lanes & Repository Layout
- **Lane 1 - N'Fadji Kake (cases/, manifests/, truth_private/):** 20 sanitized Java cases (CASE_01.java-CASE_20.java), public manifest (case_manifest_public.csv), and local-only ground truth.
- **Lane 2 - Euphreum (@asmamawu-ai21) (variants/):** Generator for Conditions A (Complete), B (Masked), C (Disagreement), and D (Provenance Gap) (~80 records).
- **Lane 3 - Kathryn Walker (@kwalerk) (scanners/):** Semgrep CE & CodeQL adapters, Evidence Ledger JSON builder, and read-only verification hooks.
- **Lane 4 - Angel (agent/):** Structured LLM triage agent + u_M (model competence) and u_E (evidence completeness) uncertainty proxies.
- **Lane 5 - Aldara (controller/):** PROCEED / VERIFY / ESCALATE decision controller with bounded verification loop (max 2 hook calls).
- **Lane 6 - Kathryn Walker (@kwalerk) and @netsiritgithub (tests/, reports/):** Schema validation, anti-leakage tests, and B1-B3 baseline evaluation summaries.

## Component commands
- python -m cases.validate_manifest
- python -m scanners.run --starter
- python -m variants.build --scanner-json reports/ledger/scanner_evidence.json
- python -m agent.evaluate --variant CASE_01_A
- python -m controller.decide --run CASE_01_A
- python -m reports.summarize

## Integrated v2 experiment workflow

Use Python in an activated virtual environment. Install the pinned scanner dependencies with `python -m pip install -r scanners/requirements.txt` and the agent SDK with `python -m pip install google-genai`. See [scanner setup](scanners/README.md) for CodeQL 2.27.4, JDK 17 and source dependencies. Existing stored scanner evidence supports the experiment; live verification requires Semgrep 1.185.0 on PATH.

Keep GEMINI_API_KEY in your local environment, never in Git. Set GEMINI_MODEL explicitly. Ground truth stays local under truth_private/ and is read only by evaluation, never by the agent. A fresh clone requires the evaluation owner's private truth file to calculate correctness; its absence must not be replaced by invented labels.

```powershell
python -m cases.validate_manifest
python -m pytest -q
$env:GEMINI_MODEL = "gemini-3.1-flash-lite"
python -m agent.experiment --cases CASE_01 CASE_02 --out reports/experiments/final-v2
# Inspect the preview before executing real model calls.
python -m agent.experiment --cases CASE_01 CASE_02 --out reports/experiments/final-v2 --execute
python -m reports.experiment_summary --run reports/experiments/final-v2 --write
```

Choose a new output directory for each execution. Preview makes no API calls. Execution uses quota and may incur cost, including retries. The experiment runner applies full-source-reassessment-v2: at most two verification attempts per observation, with automatic reassessment after successful source-bound hooks. The standalone controller CLI retains its existing behavior without the reassessment callback.

B1 receives full source without scanners; one response is reused across eligible conditions for each case. B2 receives full source and condition-specific scanners. B3 starts from B2 and may acquire more evidence and use more model calls. C uses natural disagreements only; unavailable C observations are not deferrals. A and C can be identical for a naturally disagreeing case. The v2 experiment runner strips the actual scanner provenance fields for D; the legacy variant generator removes a narrower set. See [experiment protocol](docs/experiment_protocol.md).

Use `reports.experiment_summary` for isolated v2 runs. The existing `reports.summarize` reads legacy report locations; its saved summary is not evidence of the latest isolated experiment. Report correctness together with answer coverage, escalations, verification and reassessment counts. Passing tests and a one-case demonstration do not establish an accuracy advantage. Preserve v1 results separately from v2.
