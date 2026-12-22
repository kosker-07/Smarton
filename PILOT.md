# SMARTon internal pilot

Use Python 3.11 or later. No package install, account or provider key is needed.

* `python3 -B app.py` starts the English dashboard on loopback. Open the printed URL. Stop with Ctrl+C.
* `python3 -B app.py --build` writes `SMARTon.html`, `decisions.json`, `manifest.json` and `SMARTon-pilot.zip`. Opening the HTML file replays the seven recorded scenarios without a server.
* `python3 -B app.py --continue` evaluates a generic continuation request with no commercial authorization. GM and A15 run separately. Only preliminary documentation is allowed. No campaign or scheduled job is started.

The dashboard runs a versioned read, a scoped five-source mock broker, a per-run SQLite queue, a scripted GPT route, a separate deterministic rule check, and a temporary budget ledger. One reporting day cannot establish a trend. The fallback scenario models an unsent request; an unknown response suppresses retries. A rejected claim stops before reservation. Advertising has a zero cap. The operating allowance is simulated.

The sample identity, permissions, dates and balances exist only for this exercise. There is no live customer connection, model billing, publication, or deployment. `sources.json` records the source revisions used for the runtime. The review commit and CI links on the PR identify the assembled build.

## Review

Owner-dispatched CI checks a complete candidate SHA against its in-repository branch before executing the offline suites. The integration suite verifies the dashboard API, connector counts, isolation, simulated role decisions and packaging. Source-level shell checks are separate from browser and design acceptance. D03 reviews evidence before D02 can merge the product.

The separate `browser` dispatch uses the same `pilot/integrated` SHA on standard GitHub-hosted Ubuntu. It builds the ZIP, opens the packaged HTML in Chrome with network requests blocked, exercises the scenario controls and download, and saves full-page captures and `shots/browser.json` with the HTML digest. The generated file and the shell have different main content. Review both before recording T22.
