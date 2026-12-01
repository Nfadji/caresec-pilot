# CARE-Sec graphical results viewer

From the repository root, with Python 3.10 or newer:

```powershell
python -m dashboard
```

Your browser opens at http://127.0.0.1:8765. No extra packages or API key are needed for viewing. Stop with Ctrl+C. Use `--port 8766` if the port is busy, or `--no-browser` to open it yourself.

Select a run, case and evidence condition to inspect decisions, model/evidence uncertainty, verification and reassessment counts, saved timelines and initial B1/B2 outputs. These are saved outputs, not fresh analysis. PROCEED can accept a VULNERABLE conclusion.

The viewer discovers runs one level below both `reports/experiments/` and `reports/ledger/experiments/` using `run.json`. It supports v1 and v2 files, identifies incomplete runs and keeps unavailable conditions distinct from deferrals. View saved experiments, or use the confirmed browser workflow below to start a new experiment. Existing outputs are never modified.

Only known result projections are served, on the loopback interface. Private truth and API keys are never read. No accuracy calculation or arbitrary file access is offered. This is a local research demonstration, not a public server.

If no runs appear, confirm a run contains `run.json` and `results/reports/controller/CASE_XX_A.json`-style outputs. Follow `docs/experiment_protocol.md` to generate results. No illustrative results are supplied as actual experiments.

## Run cases from the browser

Start the dashboard from an activated environment where `GEMINI_API_KEY` and `GEMINI_MODEL` are already configured. Do not paste a key into the browser. Open **Run a new analysis**, select public cases, and choose **Preview analysis**. Planning checks eligibility and source integrity but makes no model calls. Review the selected model and maximum initial/reassessment calls, then choose **Confirm and run analysis**. Actual cost depends on billing and token usage; retries may add API requests beyond the displayed model-call count.

A confirmation expires after ten minutes and can start only one run. One job runs at a time. Progress is polled automatically and saved outputs appear when it finishes. Each run gets a new server-generated folder under reports/experiments. Interrupted outputs stay marked as incomplete. Keep the terminal open during analysis. Closing the browser does not cancel a running job. No automatic retries or accuracy summaries are initiated by the dashboard.

The server uses same-origin checks and a per-session request token for actions. It launches the existing experiment CLI through the current Python interpreter without shell commands. Private truth remains outside the analysis inputs. Viewing existing results still needs no API key or model calls. Restart the dashboard if you change its environment variables.
