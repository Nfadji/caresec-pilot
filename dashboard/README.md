# CARE-Sec graphical results viewer

From the repository root, with Python 3.10 or newer:

```powershell
python -m dashboard
```

Your browser opens at http://127.0.0.1:8765. No extra packages or API key are needed for viewing. Stop with Ctrl+C. Use `--port 8766` if the port is busy, or `--no-browser` to open it yourself.

Select a run, case and evidence condition to inspect decisions, model/evidence uncertainty, verification and reassessment counts, saved timelines and initial B1/B2 outputs. These are saved outputs, not fresh analysis. PROCEED can accept a VULNERABLE conclusion.

The viewer discovers runs one level below both `reports/experiments/` and `reports/ledger/experiments/` using `run.json`. It supports v1 and v2 files, identifies incomplete runs and keeps unavailable conditions distinct from deferrals. Generate experiments through the existing CLI, then click Refresh results. No experiment is initiated or modified by this viewer.

Only known result projections are served, on the loopback interface. Private truth and API keys are never read. No accuracy calculation or arbitrary file access is offered. This is a local research demonstration, not a public server.

If no runs appear, confirm a run contains `run.json` and `results/reports/controller/CASE_XX_A.json`-style outputs. Follow `docs/experiment_protocol.md` to generate results. No illustrative results are supplied as actual experiments.
