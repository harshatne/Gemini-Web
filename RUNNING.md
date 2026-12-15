# Running the Web Application Vulnerability Scanner on Windows

This guide covers setup, everyday scans, saved results, and troubleshooting.
For the architecture, detection algorithms, examples, and evidence format, see
[TECHNICAL_GUIDE.md](TECHNICAL_GUIDE.md). For implemented coverage and future
work, see [SECURITY_ROADMAP.md](SECURITY_ROADMAP.md).

## Prerequisites

- Windows 10 or later (the bundled Gitleaks/Trivy installer targets Windows x64)
- Python 3.11 or newer installed and available as `py` or `python`
- Internet access for the first dependency installation
- Java 17 or later if using the optional local ZAP service
- Node.js 18 or later only if running the frontend regression checks

The application is a Flask web server. Built-in TCP diagnostics use Python
sockets and DNS lookups. Install the optional native Nmap executable separately
for service/version discovery and the opt-in CVE lookup workflow. The
`python-nmap` Python package alone does not install Nmap.

## One-command startup

Open PowerShell in this project folder and run:

```powershell
.\run.bat
```

In Command Prompt, use `run.bat`.

`run.bat` will:

1. Change to the folder containing the batch file.
2. Create `.venv` if it does not exist.
3. Install or verify packages from `requirements.txt`.
4. Create the `reports` directory.
5. Start Flask on `http://127.0.0.1:5000`.

Then open **http://127.0.0.1:5000**. Stop the server with `Ctrl+C`.

The default server listens on localhost (`127.0.0.1`) with Flask debug mode
disabled.

### Confirm startup

Keep the server terminal open. In a second PowerShell window, run:

```powershell
Invoke-WebRequest http://127.0.0.1:5000/ -UseBasicParsing | Select-Object StatusCode
(Invoke-RestMethod http://127.0.0.1:5000/scanner-health).engines | Format-Table id, status, version
```

The home page should return HTTP 200. Engine availability depends on the tools
and services installed; the source scanner and local dependency inventory can
run even when the optional engines are unavailable. Health responses are cached
for 30 seconds. An available executable still needs a successful scan with its
rules/checks before its assessment can be considered complete.

## Install the additional scanner tools

From the same project folder, run:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/setup_security_tools.ps1
```

The setup provisions project-local tools under `.tools/` rather than changing
the global Python environment. It requires network access for trusted tool
downloads and any rule/check feeds. The Flask app remains usable without these
tools; missing tools produce explicit unavailable engine results.

Restart the app after setup and expand **Scanner availability** to inspect
Semgrep, Gitleaks, Trivy, and the configured local ZAP service. Refresh the
status after starting or changing a service. Additional source engines do not
execute uploaded project code or package installation hooks. They analyze a
temporary accepted-file workspace, with trusted rules/settings supplied by the
application rather than by the uploaded project.

For the ZAP workflow, run the project launcher from a second PowerShell window:

```powershell
.\start_zap.bat
```

Keep the service local. Java 17 or later must be available for the portable ZAP distribution. The
application's **ZAP staging scan** mode performs a passive check of an explicitly
authorized URL. Active attacks and crawling are not enabled by this integration;
use a separate isolated staging setup for those tests.

The installer retrieves publisher releases and checks their archive SHA-256
digests before extracting project-local binaries. Semgrep has its own virtual
environment, leaving the Flask environment separate. A local copy of the OWASP
Semgrep rule pack is saved under `.tools/rules/`; uploads cannot select or
replace it. Installed versions and archive/rule digests are recorded in
`.tools/installed.json`. The validated versions are Semgrep 1.184.0, Gitleaks
8.30.1, Trivy 0.76.2, and ZAP 2.17.0. Re-running setup can retrieve newer
publisher releases, so re-run the smoke test after updates.

ZAP starts as a hidden, headless localhost daemon on port 8080. Its key remains
in `.tools/zap-api-key`. The app loads that key automatically; do not include
`.tools/` in uploaded projects or source control. `ZAP_API_URL` and
`ZAP_API_KEY` can configure another trusted loopback daemon. No target is
visited until a user requests an authorized passive scan.

## Manual startup

```powershell
cd "D:\New folder (9)\mit\webapp-vuln-scanner"
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

If `py` is not available, replace it with `python`.

After the initial installation, start the prepared environment directly with
`.\.venv\Scripts\python.exe app.py`. This avoids the dependency-installation
step that `run.bat` repeats on startup. Activating the virtual environment is
optional when using its interpreter's full path.

## Configuration

Set environment variables in the same PowerShell window **before** starting
the server. For example, to prohibit online advisory lookup for this process:

```powershell
$env:DEPENDENCY_LOOKUP_ENABLED = 'false'
.\.venv\Scripts\python.exe app.py
```

| Environment variable | Purpose / default |
| --- | --- |
| `DEPENDENCY_LOOKUP_ENABLED` | Allows the optional OSV lookup; defaults to `true`. Each scan still needs to opt in. |
| `DEPENDENCY_HEALTH_ENABLED` | Deprecated-package and end-of-life checks for packages, runtimes and images; offline, defaults to `true`. |
| `DEPENDENCY_FRESHNESS_ENABLED` | When a scan opts in to online lookup, also read the latest release of each direct dependency from npm, PyPI, RubyGems and NuGet (package names only); defaults to `true`. |
| `SONARQUBE_URL` | Browser URL for your SonarQube server or project dashboard. Defaults to `http://localhost:9000`. |
| `QUALITY_ANALYSIS_ENABLED` | Runs the code quality, performance, and time-complexity engine on source scans; defaults to `true`. Quality thresholds (`QUALITY_THRESHOLDS`) and gate conditions (`QUALITY_GATE`) are set in `config.py`. |
| `SEMGREP_PATH`, `GITLEAKS_PATH`, `TRIVY_PATH` | Absolute executable paths. Without an override, the adapter checks project-local tools and then `PATH`. |
| `SEMGREP_RULES_PATH` | Absolute trusted local rules path. The app prefers `.tools/rules/owasp-top-ten.yml` when installed, otherwise `scanner_configs/semgrep.yml`. |
| `ZAP_API_URL` | Trusted loopback ZAP API; defaults to `http://127.0.0.1:8080`. |
| `ZAP_API_KEY` | Optional key override; otherwise the app reads `.tools/zap-api-key`. |
| `NMAP_PATH` | Optional absolute trusted Nmap executable for Network & URL scans; otherwise the adapter searches the server's `PATH`. Install the native Nmap binary separately; `python-nmap` alone does not supply it. |
| `NVD_API_KEY` | Optional server-side NVD API key for the opt-in service CVE lookup. Leave unset for unauthenticated public API access; provider rate limits and outages remain visible. Never include this value in uploaded files or reports. |
| `REPORT_ENV_FILE_SECRETS` | Lists secrets found in `.env`, `.env.*` and `*.env` files; defaults to `false`, because those files are meant to hold secrets. The report still notes how many were skipped. Secrets in code and in templates such as `.env.example` are always reported. |
| `WEBSITE_TLS_VERIFY` | TLS certificate checking for Website scans; defaults to `true`. Set it to a CA bundle path to trust a private CA, or to `false` only for a lab target with a self-signed certificate. With verification on, a target with an untrusted certificate fails to load instead of being scanned. |
| `LOG_LEVEL` | Server terminal log level: `DEBUG`, `INFO`, `WARNING` or `ERROR`; defaults to `INFO`. Scan progress, findings and request errors are logged at `INFO` and `WARNING`; `DEBUG` adds each URL tested and each credential attempt (user name only, never the password). |
| `SECRET_KEY` | Optional Flask session-signing key. Without an override, the app persists a generated key in `.security_state/session-key`. Keep it private and stable to preserve access to existing sessions. |

Upload, package, worker, retention, and process-timeout defaults are Python
settings in `config.py`; they are not all environment-variable options. The
Flask port is currently set in the `app.run(...)` call in `app.py`.

## Using the application

### SonarQube Cloud code quality

In the **Security scanner** page navigation, click **Check code quality with SonarQube**
to open SonarQube in a new browser tab. For a hosted instance, set the URL in
PowerShell before starting the app.

```powershell
$env:SONARQUBE_URL = 'https://sonarqube.example.com/'
.\.venv\Scripts\python.exe app.py
```

Use the full URL copied from your Cloud project dashboard to open that project
directly. Set `SONAR_TOKEN` in PowerShell to a SonarQube Cloud token with Execute
Analysis permission. Run this command from `webapp-vuln-scanner`, where
`sonar-project.properties` sets the Cloud project and limits analysis to this
application's source and tests.

```powershell
sonar-scanner.bat
```

From the parent workspace folder, point SonarScanner at the application folder.

```powershell
sonar-scanner.bat '-Dsonar.projectBaseDir=webapp-vuln-scanner'
```

[SonarQube Cloud scanner setup](https://docs.sonarsource.com/sonarqube-cloud/analyzing-source-code/scanners/sonarscanner-cli)

### Network CVE assessment

Open `http://127.0.0.1:5000/network-scan`, enter one authorized IP address or URL,
and choose the common, web, or custom port profile. Select **Nmap** for
service/version discovery. If Nmap is outside `PATH`, set `NMAP_PATH` to its
absolute trusted executable before starting Flask. Check **Scanner readiness**
and refresh after the health cache expires.

For a workbook, select **Upload target inventory**, preview the accepted entries,
and use **Check selected modules** to check DNS and selected local tools. Start
the local ZAP service with `start_zap.bat` when passive analysis is selected.
Grouped failure messages show the affected asset counts and recovery steps.

Run the scanner from a terminal with outbound network access, for example with
`run.bat`. If every asset fails or no services can be reached, review local
firewall rules, VPN routing, and execution sandbox restrictions. A zero finding
count with incomplete assessments remains unassessed. Correct the reported
failure and repeat the scan to obtain fresh evidence.

Enable **CVE lookup** only when you want detected exact CPE product/version
identities sent to NVD. This is off by default and requires Nmap. No Qualys
account is needed. An optional NVD API key can be set privately in the server's
environment before startup. Target IP/URL and uploaded source are not sent to
the advisory provider. Review per-service unresolved/partial/failed states.

CVE matches are version-correlation candidates. Validate vendor patch levels
and actual exposure before deciding remediation. CVSS and priority are
reported separately. A CISA KEV badge describes known exploitation elsewhere;
it is not evidence that your target was compromised. Keep the same browser
session when downloading the HTML or JSON report.

### Import an existing Qualys report

On the network page, choose **Qualys report import** and upload one supported
Qualys VM JSON extended or CSV report, up to 8 MiB. No Qualys login, network
connection to the reported hosts, or subscription is needed to read an export
you already have. This does not supply a live Qualys scanning engine.

Review source scan status/date, host inventory, partial-import warnings,
unassessed records, and the original Qualys severity/classification. Imported
confirmed findings are third-party report claims, not a new verification by
this application. Export HTML or JSON to retain that provenance. See
[README.md](README.md#import-an-existing-qualys-report) for supported formats
and severity mapping.

### Scan a codebase ZIP

1. Keep **Codebase ZIP** selected in the web interface.
2. Choose a ZIP containing your source files, templates, configuration, and
   dependency manifests. Leave out `.venv`, `node_modules`, and other generated
   or vendored folders.
3. Optionally select **Check known dependency vulnerabilities online**. It is
   off by default. OSV.dev receives package names, ecosystems, and exact
   versions; source code and file paths are not sent. The same option reads the
   latest release of each direct dependency from the public npm, PyPI, RubyGems
   and NuGet registries, which receive package names only. Include supported
   lockfiles for resolved transitive dependencies. Without this option, package
   inventory, deprecated and end-of-life checks, and source review remain offline.
   Choose the additional **Semgrep**, **Gitleaks**, and **Trivy** engines you want
   to run. Their availability and scan status are shown separately; a missing
   engine is not treated as a clean scan.
4. Start the scan and review the file totals, dependency status, warnings, and all ten OWASP
   Top 10:2025 category coverage rows.
5. Each finding shows the file path, page/file name, 1-based line number,
   flagged code, nearby code, confidence, and recommended fix.
6. Dependency findings also show package/version, advisory identifiers, CVE
   aliases when available, and reported fixed releases. A manifest line is the
   declaration/lock location, not a vulnerable application call site.
7. Download the HTML, PDF or JSON report. All include those source locations and
   code excerpts, along with scope and analysis limitations. Reports are saved
   under `reports`. To download only some sections, or to leave out minor
   issues, open **Report contents** above the results first.

The browser follows the background scan job and displays progress. A scan
identifier and input hash accompany the result. Reports for stored jobs are
generated from the server's result, rather than trusting a modified copy sent
back by the browser. Keep the same browser session to access your stored jobs.
Gitleaks-detected values are redacted in combined findings, but reports can
still contain other sensitive source or reviewer information.

### Scan codebase performance

1. Select **Performance** in the navigation, or open
   `http://127.0.0.1:5000/performance`.
2. Upload a source ZIP, excluding installed dependencies and generated output.
   The limits are 16 MiB per request, 50 MiB expanded, 2 MiB per accepted file,
   and 1,000 files to assess, with the same archive validation as security scans.
3. Start the scan and wait for the background job to complete. Review source
   size and line counts, file/function tables, complexity and duplication
   signals, and findings with source evidence and recommendations. Filter
   findings by category or severity to focus the review.
4. Download an HTML or JSON report. Keep the same browser session to access
   stored jobs and reports.

Unminified `.css` source is included in performance uploads; minified `.css`
remains excluded. This additional file support does not change the security
scan's default source coverage.

This workflow needs no optional native scanner tools or network lookup. It
reads uploaded code as data and does not run it, install packages, or build the
application. Python receives AST analysis; other accepted languages have limited
lexical analysis. Parsing failures and analysis limits remain visible.
Python files above 512 KiB or 150,000 AST nodes fall back to lexical inventory;
a scan assesses at most 1,000 Python functions and retains 2,000 findings.
Duplicate matching uses qualifying six-line normalized blocks with bounded
indexing. Review partial-coverage warnings. Unavailable AST or function metrics
show `null`/not measured rather than zero.

Measured source properties and estimated hotspots are distinct from runtime
measurements. Nested-loop descriptions do not establish exact Big O behavior.
CPU time, memory use, latency percentiles, throughput, database/cache behavior,
Core Web Vitals, and compressed production bundles require separate profiling,
load tests, or browser/build measurements. No runtime speed score is inferred.

Large comments usually affect maintenance and source size; when delivered to a
browser they can also add transfer/parsing work. They do not generally slow an
already-running program. Validate possible unused imports, local values, or
unreachable code against framework hooks and dynamic usage before removing it.
Performance findings are recorded separately from security vulnerabilities.

For an API submission, use multipart `file` and optionally `background=true`
with `POST /scan-performance`. Background responses return HTTP 202 with
`scan_id` and `status_url`; poll that URL with the same session cookies. Generate
reports through `POST /generate-report` with the completed `scan_id` and
`format: "html"` or `"json"`.

### SBOM and manual review

Use **SBOM import** to upload a CycloneDX JSON package inventory. Enable online
lookup only if you want exact public package identities sent to OSV.dev.
External SBOM references are not fetched. Unsupported identities remain
unassessed, and the supplied inventory is not proof of the deployed versions.

Completed codebase/SBOM jobs can download a **CycloneDX SBOM**. The exporter
retains known package identities and locations; it does not invent missing
dependency relationships.

Expand **Manual security review**, load the checklist, and record review
decisions and evidence. Save the checklist before generating a new report to
include the latest reviewer notes. Manual results stay separate from automated
findings and do not establish a security certification.

ZIP limits are 16 MiB uploaded (including the request envelope), 50 MiB expanded,
2 MiB per source file, and 1,000 files to assess. Files inside skipped folders
such as `node_modules`, `.git`, virtual environments and `dist`/`build` count
toward neither the file count nor the expanded size, but every ZIP entry counts
toward a 20,000-entry ceiling. If you see "ZIP has N files to assess", the
message names the largest folders: zip only the source you want assessed, for
example with `git archive --format=zip -o source.zip HEAD`. Use stored/uncompressed or
DEFLATE ZIP compression; other methods such as BZIP2 and LZMA are rejected.
Unsafe paths, links, malformed archives, and encrypted entries are rejected.
Unsupported/binary and excluded files are skipped. If no supported files remain, the request fails with HTTP
400 instead of reporting a clean scan.

Results stop at 2,000 findings and warn when further findings were omitted.
Source line excerpts are capped at 1,000 characters with a visible truncation
marker; JSON also includes truncation flags. Original file paths and line
numbers remain available for locating the full code.

Source analysis runs without executing uploaded code or installing its
dependencies. It uses static heuristics and can miss issues or flag safe code;
no findings does not demonstrate security or OWASP compliance. Review the
coverage limits in the report. Generated reports contain source excerpts and
can include sensitive values.

Online dependency results marked `disabled`, `partial`, `unavailable`, or
`no_dependencies` are not clean assessments. Review unresolved ranges,
unsupported formats, and service/limit warnings. A completed lookup only checks
known advisories for the exact versions included; it cannot establish that all
security issues have been found. The [security roadmap](SECURITY_ROADMAP.md)
describes the implemented layers and remaining coverage limits.

### Passive ZAP scan

1. Start the installed local service with `.\start_zap.bat` and verify its
   status under **Scanner availability**.
2. Select **ZAP staging scan**, enter the exact authorized HTTP/HTTPS URL, and
   confirm authorization. Add literal excluded paths if needed.
3. Start the scan, then review the ZAP engine status and URL evidence.

This mode requests one URL without following redirects and waits for passive
alerts; it does not run the built-in website payload checks or a ZAP spider.
Active ZAP mode is rejected. Default exclusions include `/logout`, `/signout`,
`/delete`, and `/remove` and their descendants; choose a read-only target route.

### Scan a running website

1. Select the website workflow.
2. Enter a target URL, including `http://` or `https://`, and select the scan types.
3. Start the scan and wait for the results.
4. Generate an HTML or JSON report.

The existing website checks have narrower coverage than source scanning and
cannot identify the server's source file or line number. Website scans send
test payloads and can submit forms, affecting application state.

Only scan systems that you own or have explicit permission to test. Scanning
third-party systems without authorization may be illegal.

The built-in website workflow uses requests and HTML parsing, rather than a
browser. Its link discovery is limited to the target's network location, but
redirects and form actions are not strictly confined to that location. Review
the target's redirects and forms before testing it. See the
[technical guide](TECHNICAL_GUIDE.md#website-detection) for the exact detection
criteria and limitations.

## Saved jobs, review, and reports

Codebase, performance, SBOM, and ZAP scans use session-owned stored jobs. The website and
authentication endpoints return their results synchronously. Keep the same
browser session and hostname: `localhost` and `127.0.0.1` have separate cookies.

- `.security_state/scans.sqlite3` stores job metadata, result snapshots,
  reviewer notes, report ownership, and events. It does not retain the full
  uploaded archive; result excerpts can still contain sensitive information.
- Background processing uses two worker threads with capacity for four total
  queued/running jobs. Further submissions receive HTTP 429 until space is free.
- Finished jobs become eligible for removal 24 hours after creation. The store
  also retains at most 50 finished records. Cleanup happens during subsequent
  store operations and removes registered report files too.
- Restarting the server marks unfinished jobs failed; resubmit them. Completed
  records persist until cleanup or deletion, subject to session ownership.
- Save manual review notes before exporting a new report. Existing report
  files are snapshots and do not update when notes change.
- `DELETE /scan-jobs/{scan_id}` removes a finished owned job and its registered
  reports. Running/queued jobs cannot be deleted through this endpoint.

HTML, PDF and JSON reports are written to `reports/`; SBOM output is CycloneDX JSON.
PDF output needs the `reportlab` package from `requirements.txt`; without it the
PDF request returns 503 and HTML and JSON still work.
Download artifacts you need to retain before automatic cleanup. CLI artifacts
are written to the chosen output directory and are separate from web job
retention.

## Command-line scans and verification

Run a source-directory assessment without starting Flask:

```powershell
.\.venv\Scripts\python.exe scripts/security_scan.py --path . --output reports/ci --fail-on HIGH
```

To require the additional installed engines:

```powershell
.\.venv\Scripts\python.exe scripts/security_scan.py --path . --output reports/ci --engines semgrep,gitleaks,trivy --require-engines --fail-on HIGH
```

To leave test code out of a directory scan, as the GitHub Actions workflow
does, add `--exclude` with a relative glob or directory (repeatable). `*` also
matches across `/`. The report's limitations list each pattern and how many
files it skipped, because findings in those files are not reported:

```powershell
.\.venv\Scripts\python.exe scripts/security_scan.py --path . --output reports/ci --engines semgrep --require-engines --fail-on HIGH --exclude 'tests/**'
```

To assess one source file without creating a ZIP:

```powershell
.\.venv\Scripts\python.exe scripts/security_scan.py --path Example.java --output reports/single-file --fail-on HIGH
.\.venv\Scripts\python.exe scripts/security_scan.py --path config.json --input-type source --output reports/config
```

The web interface also offers **Single file**; upload one supported file and
click **Analyze file**. The default per-file limit is 2 MiB. The
[language table](TECHNICAL_GUIDE.md#supported-language-files-and-analysis-depth)
lists Python, Java, C/C++, TypeScript, and the other supported formats and their
analysis limits. One file does not provide the rest of its project's context.

`--path` also accepts a ZIP or CycloneDX JSON file. Standalone `.json` defaults
to SBOM assessment; use `--input-type source` for configuration or `package.json`,
or `--input-type sbom` to select CycloneDX explicitly. Add `--online` for OSV queries
and `--baseline previous-report.json` for fingerprint comparison. Output includes
HTML, JSON, and `sbom.cdx.json`. Baseline comparison reports new/resolved/unchanged
counts; it does not restrict the severity gate to new findings.

Exit codes are `0` when the configured gate passes, `1` for findings at or above
the severity threshold, and `2` for invalid input or incomplete required engines.
A zero exit code still requires checking warnings and scope: unselected engines
and unresolved dependencies may remain unassessed.

Run the offline regression checks after changing the scanner:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
node tests/test_frontend.js
node tests/test_performance_frontend.js
node tests/test_network_frontend.js
```

To check installed engines against synthetic files and a local HTTP fixture,
start ZAP and run:

```powershell
.\.venv\Scripts\python.exe scripts/smoke_security_tools.py
```

The smoke check exercises installed tools; the offline tests use fixtures and
mocks and do not establish that native tools or ZAP are installed.

## Troubleshooting

### A scanner is unavailable or timed out

Expand **Scanner availability** and review the corresponding engine result.
Install the project-local tool, check its configured path and trusted rules,
and retry a smaller source subset if the process exceeded its time limit.
ZAP also needs its local service running; installing its files alone does not
make its API available. `unavailable`, `failed`, `timeout`, and `partial` results
have not assessed all requested inputs.

### ZAP does not start or reports unavailable

Run `java -version` and confirm Java 17 or later is on `PATH`, then run
`.\start_zap.bat`. Check that another service is not using port 8080 and that
the app and ZAP use the same API URL/key. Refresh health after its 30-second
cache expires. Do not publish `.tools/zap-api-key` when sharing diagnostic logs.

### Scan or report returns 404 after it worked earlier

Use the same browser session and hostname used to create it. Private browsing,
cleared cookies, or changing the signing key can lose session ownership. The
job or report may also have expired or been deleted. Submit the input again
and export the new result; changing a scan identifier does not grant access.

### Scan queue is full or a job failed after restart

HTTP 429 means all four background slots are occupied; wait for one to finish.
An interrupted job is not automatically resumed. Resubmit it after restarting
the server, and inspect engine warnings if the new job completes only partially.

### `python` or `py` is not recognized

Install Python 3.11+ from the official Python website and enable **Add Python
to PATH** during installation. Reopen the terminal and run `.\run.bat` again.

### Port 5000 is already in use

Stop the process using port 5000, or change the `port=5000` value at the end of
`app.py` and use the matching URL in your browser.

### Dependency installation fails

Read the pip error in the server terminal and confirm internet/proxy access.
Retry with `.\.venv\Scripts\python.exe -m pip install -r requirements.txt`.
If the environment is broken or uses an unsupported Python version, recreate
only this project's `.venv` and rerun `.\run.bat`. The virtual environment is
generated locally and is ignored by Git.
